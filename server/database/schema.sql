-- Scan history storage (roadmap: persistence is not wired up yet).
CREATE DATABASE IF NOT EXISTS website_security_checker;
USE website_security_checker;

CREATE TABLE IF NOT EXISTS scans (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  url VARCHAR(2048) NOT NULL,
  final_url VARCHAR(2048) NULL,
  score TINYINT UNSIGNED NULL CHECK (score BETWEEN 0 AND 100),
  results JSON NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
