"""
CodeRed — Secure Server-Side Session Manager
Provides cryptographically secure session tokens, role binding, idle timeout,
maximum lifetime enforcement, and file-backed persistence across server reloads.
"""

import os
import json
import secrets
import threading
from datetime import datetime, timezone
from typing import Optional, Dict, Any, Tuple

DEFAULT_IDLE_TIMEOUT_SECONDS = 60 * 60  # 60 minutes of inactivity
DEFAULT_MAX_LIFETIME_SECONDS = 24 * 60 * 60  # 24 hours absolute maximum


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_to_datetime(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


class UserSession:
    """Represents an authenticated user session."""

    def __init__(
        self,
        session_id: str,
        user_id: int,
        role: str,
        email: str,
        created_at: Optional[datetime] = None,
        last_accessed: Optional[datetime] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        data: Optional[Dict[str, Any]] = None,
    ):
        self.session_id = session_id
        self.user_id = user_id
        self.role = role
        self.email = email
        self.created_at = created_at or _utc_now()
        self.last_accessed = last_accessed or _utc_now()
        self.ip_address = ip_address
        self.user_agent = user_agent
        self.data = data or {}

    def is_expired(self, idle_timeout: int, max_lifetime: int) -> bool:
        now = _utc_now()
        if (now - self.created_at).total_seconds() > max_lifetime:
            return True
        if (now - self.last_accessed).total_seconds() > idle_timeout:
            return True
        return False

    def touch(self):
        self.last_accessed = _utc_now()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "user_id": self.user_id,
            "role": self.role,
            "email": self.email,
            "created_at": self.created_at.isoformat(),
            "last_accessed": self.last_accessed.isoformat(),
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "data": self.data,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "UserSession":
        return cls(
            session_id=d["session_id"],
            user_id=d["user_id"],
            role=d.get("role", "donor"),
            email=d.get("email", ""),
            created_at=_iso_to_datetime(d.get("created_at")),
            last_accessed=_iso_to_datetime(d.get("last_accessed")),
            ip_address=d.get("ip_address"),
            user_agent=d.get("user_agent"),
            data=d.get("data") or {},
        )


class SessionStore:
    """
    Thread-safe, file-persisted session store.
    Survives server restarts and background task reloads.
    """

    def __init__(
        self,
        filepath: Optional[str] = None,
        idle_timeout: int = DEFAULT_IDLE_TIMEOUT_SECONDS,
        max_lifetime: int = DEFAULT_MAX_LIFETIME_SECONDS,
    ):
        self.idle_timeout = idle_timeout
        self.max_lifetime = max_lifetime
        self._lock = threading.RLock()
        self._sessions: Dict[str, UserSession] = {}
        self._last_mtime: float = 0.0

        if filepath is None:
            backend_dir = os.path.dirname(os.path.abspath(__file__))
            filepath = os.path.join(backend_dir, "sessions.json")
        self.filepath = filepath
        self._load_from_disk()

    def _load_from_disk(self):
        with self._lock:
            if not os.path.exists(self.filepath):
                self._sessions = {}
                self._last_mtime = 0.0
                return
            try:
                self._last_mtime = os.path.getmtime(self.filepath)
                with open(self.filepath, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                loaded = {}
                for sid, data in raw.items():
                    try:
                        sess = UserSession.from_dict(data)
                        if not sess.is_expired(self.idle_timeout, self.max_lifetime):
                            loaded[sid] = sess
                    except Exception:
                        pass
                self._sessions = loaded
            except Exception as e:
                print(f"[SessionStore] Notice: fresh session file initialized ({e})")
                self._sessions = {}

    def _reload_if_changed_locked(self):
        if not os.path.exists(self.filepath):
            return
        try:
            mtime = os.path.getmtime(self.filepath)
            if mtime > self._last_mtime:
                self._load_from_disk()
        except Exception:
            pass

    def _save_to_disk_locked(self):
        try:
            raw = {sid: sess.to_dict() for sid, sess in self._sessions.items()}
            temp_path = f"{self.filepath}.tmp"
            with open(temp_path, "w", encoding="utf-8") as f:
                json.dump(raw, f, indent=2)
            if os.path.exists(self.filepath):
                try:
                    os.replace(temp_path, self.filepath)
                except Exception:
                    os.remove(self.filepath)
                    os.rename(temp_path, self.filepath)
            else:
                os.rename(temp_path, self.filepath)
            self._last_mtime = os.path.getmtime(self.filepath)
        except Exception as e:
            print(f"[SessionStore] Warning: failed to persist sessions: {e}")

    def create_session(
        self,
        user_id: int,
        role: str,
        email: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        data: Optional[Dict[str, Any]] = None,
    ) -> UserSession:
        token = secrets.token_urlsafe(32)
        sess = UserSession(
            session_id=token,
            user_id=user_id,
            role=role,
            email=email,
            ip_address=ip_address,
            user_agent=user_agent,
            data=data or {},
        )
        with self._lock:
            self._reload_if_changed_locked()
            self._sessions[token] = sess
            self._save_to_disk_locked()
        return sess

    def get_session(self, token: Optional[str]) -> Optional[UserSession]:
        if not token:
            return None
        with self._lock:
            sess = self._sessions.get(token)
            if not sess:
                self._reload_if_changed_locked()
                sess = self._sessions.get(token)
            if not sess:
                return None
            if sess.is_expired(self.idle_timeout, self.max_lifetime):
                del self._sessions[token]
                self._save_to_disk_locked()
                return None
            return sess

    def validate_session(
        self, token: Optional[str], touch: bool = True
    ) -> Tuple[bool, str, Optional[UserSession]]:
        """
        Validates token.
        Returns: (is_valid: bool, reason: str, session: Optional[UserSession])
        reasons: 'valid', 'missing', 'not_found', 'expired'
        """
        if not token:
            return False, "missing", None
        with self._lock:
            sess = self._sessions.get(token)
            if not sess:
                self._reload_if_changed_locked()
                sess = self._sessions.get(token)
            if not sess:
                return False, "not_found", None
            if sess.is_expired(self.idle_timeout, self.max_lifetime):
                del self._sessions[token]
                self._save_to_disk_locked()
                return False, "expired", None
            if touch:
                sess.touch()
                self._save_to_disk_locked()
            return True, "valid", sess

    def destroy_session(self, token: Optional[str]) -> bool:
        if not token:
            return False
        with self._lock:
            self._reload_if_changed_locked()
            if token in self._sessions:
                del self._sessions[token]
                self._save_to_disk_locked()
                return True
            return False

    def destroy_user_sessions(self, user_id: Any) -> int:
        """Destroys all active sessions belonging to the specified user."""
        try:
            uid = int(getattr(user_id, "id", user_id))
        except (ValueError, TypeError):
            return 0
        with self._lock:
            self._reload_if_changed_locked()
            to_delete = [
                sid for sid, sess in self._sessions.items()
                if sess.user_id == uid
            ]
            for sid in to_delete:
                del self._sessions[sid]
            if to_delete:
                self._save_to_disk_locked()
            return len(to_delete)

    def cleanup_expired(self) -> int:
        with self._lock:
            self._reload_if_changed_locked()
            expired_keys = [
                sid
                for sid, sess in self._sessions.items()
                if sess.is_expired(self.idle_timeout, self.max_lifetime)
            ]
            for sid in expired_keys:
                del self._sessions[sid]
            if expired_keys:
                self._save_to_disk_locked()
            return len(expired_keys)

    # ── Backward compatibility helpers for dict-like & set-like access ──
    def __contains__(self, token: str) -> bool:
        return self.get_session(token) is not None

    def __getitem__(self, token: str) -> int:
        sess = self.get_session(token)
        if sess is None:
            raise KeyError(token)
        return sess.user_id

    def __setitem__(self, token: str, user_id: int):
        with self._lock:
            self._reload_if_changed_locked()
            sess = self._sessions.get(token)
            if sess:
                sess.user_id = user_id
                sess.touch()
            else:
                sess = UserSession(
                    session_id=token,
                    user_id=user_id,
                    role="donor",
                    email="",
                )
                self._sessions[token] = sess
            self._save_to_disk_locked()

    def __delitem__(self, token: str):
        self.destroy_session(token)

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)

    def __iter__(self):
        with self._lock:
            return iter(list(self._sessions.keys()))

    def get(self, token: str, default=None):
        sess = self.get_session(token)
        return sess.user_id if sess else default

    def pop(self, token: str, default=None):
        with self._lock:
            self._reload_if_changed_locked()
            sess = self._sessions.pop(token, None)
            if sess:
                self._save_to_disk_locked()
                return sess.user_id
            return default

    def items(self):
        with self._lock:
            return [(sid, sess.user_id) for sid, sess in list(self._sessions.items())]

    def keys(self):
        with self._lock:
            return list(self._sessions.keys())

    def values(self):
        with self._lock:
            return [sess.user_id for sess in self._sessions.values()]

    def remove(self, token: str):
        if not self.destroy_session(token):
            raise KeyError(token)

    def discard(self, token: str):
        self.destroy_session(token)


# Singleton session store instance
session_store = SessionStore()
