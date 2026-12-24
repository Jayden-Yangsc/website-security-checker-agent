-- Website Security Checker (agent edition) database schema.
-- Safe to re-run: creates the database/tables only if they do not exist
-- and never drops existing data. Stores classic and agent scans; the
-- agent edition's results JSON includes the full tool-call trace.

CREATE DATABASE IF NOT EXISTS website_security_checker
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE website_security_checker;

CREATE TABLE IF NOT EXISTS scans (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  url VARCHAR(2048) NOT NULL,
  final_url VARCHAR(2048) NULL,
  score TINYINT UNSIGNED NULL,
  results JSON NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_scans_created_at (created_at),
  CONSTRAINT chk_scans_score CHECK (score IS NULL OR score BETWEEN 0 AND 100)
) ENGINE=InnoDB;
