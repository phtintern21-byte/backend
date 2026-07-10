create database codered;
use codered;

/* -----------------------------------------------------------------------
   1.  Users  (used by register.js, login.js, api.js, auth.js)
------------------------------------------------------------------------ */
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(255) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    phone_number VARCHAR(20) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    blood_type VARCHAR(5) NOT NULL,
    address TEXT,
    city VARCHAR(100),
    state VARCHAR(100),
    postal_code VARCHAR(20),
    date_of_birth date,
    gender VARCHAR(20),
    last_donated DATE DEFAULT NULL,
    health_conditions JSON DEFAULT (JSON_ARRAY()),
    role ENUM('donor','admin','manager','blood_bank') NOT NULL DEFAULT 'donor',
    is_admin BOOLEAN DEFAULT FALSE,
    is_manager BOOLEAN DEFAULT FALSE,
    is_blood_bank BOOLEAN DEFAULT FALSE,
    latitude  DECIMAL(9,6) NULL,
    longitude DECIMAL(9,6) NULL,
    location_updated_at TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

/* -----------------------------------------------------------------------
Index for faster filtering
------------------------------------------------------------------------ */
CREATE INDEX idx_users_lat ON users(latitude);
CREATE INDEX idx_users_lng ON users(longitude);


 
INSERT INTO users (
    email, password_hash, full_name, blood_type, date_of_birth,
    gender, phone_number, address, role, is_admin, is_manager, is_blood_bank
) VALUES (
    'admin@gmail.com',
    '$2b$12$ppVbFkq9W9CXjbq3vOoHuOUUlXLTA7DLLn09/cIqxgq0d2B9U9BgO',
    'Admin User',
    'O+',
    '1990-01-01',
    'Male',
    '9876543210',
    'Admin Address',
    'admin',
    TRUE,
    FALSE,
    FALSE
);

/* -----------------------------------------------------------------------
   2.  Blood Requests  (used by bloodRequest.js, bloodRequestsList.js, api.js)
------------------------------------------------------------------------ */
CREATE TABLE IF NOT EXISTS blood_requests (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,                       -- requester (FK → users)
    patient_name    VARCHAR(255)  NOT NULL,
    blood_type      VARCHAR(5)    NOT NULL,
    units_required  INT           NOT NULL DEFAULT 1,
    hospital_name   VARCHAR(255)  NOT NULL,
    hospital_address TEXT         NOT NULL,
    contact_person  VARCHAR(255)  NOT NULL,
    contact_number  VARCHAR(30)   NOT NULL,
    urgency         ENUM('low','normal','high','critical') DEFAULT 'normal',
    notes           TEXT,
    required_date   DATE,
    status          ENUM('pending','approved','rejected','in_progress',
                         'completed','cancelled')        DEFAULT 'pending',
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE CASCADE ON UPDATE CASCADE
);

/* -----------------------------------------------------------------------
   3.  Donations  (dashboard.js expects /donations/my & /upcoming-donations)
------------------------------------------------------------------------ */
CREATE TABLE IF NOT EXISTS donations (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    user_id        INT          NOT NULL,                -- donor (FK → users)
    blood_type     VARCHAR(5)   NOT NULL,
    units_donated  INT          NOT NULL DEFAULT 1,
    donation_date  DATE         NOT NULL,
    location       VARCHAR(255),
    notes          TEXT,
    status         VARCHAR(50)  NOT NULL DEFAULT 'completed',
    verified_by    VARCHAR(255) NULL,
    blood_drive_id INT          NULL,
    recorded_by_id INT          NULL,
    created_at     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_donations_user (user_id),
    INDEX idx_donations_date (donation_date),
    INDEX idx_donations_status (status),
    FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE CASCADE ON UPDATE CASCADE
);

/* -----------------------------------------------------------------------
   4.  Blood Inventory  (adminDashboard.js → /blood-bank/stats & /inventory)
------------------------------------------------------------------------ */
CREATE TABLE IF NOT EXISTS blood_inventory (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    blood_type      VARCHAR(5)  NOT NULL,
    units_available INT         NOT NULL,
    expiry_date     DATE,
    status          ENUM('available','reserved','transfused','expired','pending_test')
                    DEFAULT 'available',
    blood_bank_id   INT NULL,
    min_threshold   INT NOT NULL DEFAULT 10,
    last_updated    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                     ON UPDATE CURRENT_TIMESTAMP
);

/* -----------------------------------------------------------------------
   5.  Login Activity  (adminDashboard.js → /auth/login-activity)
------------------------------------------------------------------------ */
CREATE TABLE IF NOT EXISTS login_activity (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    user_id     INT NULL,                      -- null for failed / anonymous attempts
    username    VARCHAR(255),
    ip_address  VARCHAR(45),
    location    VARCHAR(255),
    status      ENUM('success','failed') NOT NULL,
    login_time  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE SET NULL ON UPDATE CASCADE
);

/* -----------------------------------------------------------------------
   6.  Blood Drives
------------------------------------------------------------------------ */
CREATE TABLE IF NOT EXISTS blood_drives (
  id                    INT AUTO_INCREMENT PRIMARY KEY,
  manager_name          VARCHAR(255) NOT NULL,
  initiator_name        VARCHAR(255) NOT NULL,
  initiator_email       VARCHAR(255) NULL,
  location              VARCHAR(255) NOT NULL,
  start_date            DATE NOT NULL,
  end_date              DATE NOT NULL,
  blood_units_collected INT NOT NULL DEFAULT 0,
  team_size             INT NOT NULL,
  coordinators          JSON NULL,
  status                ENUM('upcoming','active','completed','cancelled') DEFAULT 'upcoming',
  created_at            TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

/* -----------------------------------------------------------------------
   7a. Blood Drive ↔ Bank Collaborations
------------------------------------------------------------------------ */
CREATE TABLE IF NOT EXISTS blood_drive_collaborations (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    blood_drive_id  INT NOT NULL,
    blood_bank_id   INT NOT NULL,
    role            VARCHAR(50) DEFAULT 'collection_point',
    blood_types     JSON NOT NULL,
    units_committed INT NOT NULL DEFAULT 0,
    status          VARCHAR(50) DEFAULT 'confirmed',
    notes           TEXT NULL,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_drive_collab_drive (blood_drive_id),
    INDEX idx_drive_collab_bank (blood_bank_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

/* -----------------------------------------------------------------------
   7.  Blood Banks  (facility registration & portal)
------------------------------------------------------------------------ */
CREATE TABLE IF NOT EXISTS blood_banks (
    id                INT AUTO_INCREMENT PRIMARY KEY,
    user_id           INT NOT NULL UNIQUE,
    facility_name     VARCHAR(255) NOT NULL,
    license_number    VARCHAR(100) NULL,
    contact_person    VARCHAR(255) NOT NULL,
    phone             VARCHAR(20) NOT NULL,
    address           TEXT NOT NULL,
    city              VARCHAR(100) NOT NULL,
    state             VARCHAR(100) NOT NULL,
    postal_code       VARCHAR(20) NULL,
    operating_hours   VARCHAR(255) NULL,
    description       TEXT NULL,
    latitude          DECIMAL(9,6) NULL,
    longitude         DECIMAL(9,6) NULL,
    status            ENUM('pending','approved','rejected','suspended') DEFAULT 'pending',
    created_at        TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at        TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE CASCADE ON UPDATE CASCADE
);

-- Run on existing databases:
-- ALTER TABLE users ADD COLUMN role ENUM('donor','admin','manager','blood_bank') NOT NULL DEFAULT 'donor' AFTER health_conditions;
-- ALTER TABLE users ADD COLUMN is_blood_bank BOOLEAN DEFAULT FALSE;
-- ALTER TABLE blood_inventory ADD COLUMN blood_bank_id INT NULL;
-- UPDATE users SET role = 'admin' WHERE is_admin = 1;
-- UPDATE users SET role = 'manager' WHERE is_manager = 1 AND is_admin = 0;
-- UPDATE users SET role = 'blood_bank' WHERE is_blood_bank = 1;

