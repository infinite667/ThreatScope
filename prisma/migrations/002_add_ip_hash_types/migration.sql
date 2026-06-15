-- Migration 002: Add IP and HASH to ScanType enum
ALTER TABLE `scans`
  MODIFY COLUMN `type` ENUM('FILE', 'URL', 'EMAIL', 'IP', 'HASH') NOT NULL;
