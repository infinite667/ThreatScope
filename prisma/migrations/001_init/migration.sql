-- CreateTable
CREATE TABLE `users` (
    `id` VARCHAR(191) NOT NULL,
    `name` VARCHAR(191) NOT NULL,
    `email` VARCHAR(191) NOT NULL,
    `password` VARCHAR(191) NOT NULL,
    `role` ENUM('GUEST', 'USER', 'ADMIN') NOT NULL DEFAULT 'USER',
    `emailVerified` DATETIME(3) NULL,
    `createdAt` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updatedAt` DATETIME(3) NOT NULL,

    UNIQUE INDEX `users_email_key`(`email`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- CreateTable
CREATE TABLE `scans` (
    `id` VARCHAR(191) NOT NULL,
    `type` ENUM('FILE', 'URL', 'EMAIL') NOT NULL,
    `status` ENUM('PENDING', 'PROCESSING', 'DONE', 'ERROR') NOT NULL DEFAULT 'PENDING',
    `userId` VARCHAR(191) NULL,
    `guestEmail` VARCHAR(191) NULL,
    `filename` VARCHAR(191) NULL,
    `fileSize` VARCHAR(191) NULL,
    `mimeType` VARCHAR(191) NULL,
    `url` TEXT NULL,
    `md5` VARCHAR(191) NULL,
    `sha1` VARCHAR(191) NULL,
    `sha256` VARCHAR(64) NULL,
    `riskScore` INTEGER NOT NULL DEFAULT 0,
    `riskLabel` ENUM('CLEAN', 'SUSPICIOUS', 'MALICIOUS', 'UNKNOWN') NOT NULL DEFAULT 'UNKNOWN',
    `analysisJson` LONGTEXT NULL,
    `createdAt` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    `updatedAt` DATETIME(3) NOT NULL,

    INDEX `scans_sha256_idx`(`sha256`),
    INDEX `scans_userId_idx`(`userId`),
    INDEX `scans_guestEmail_idx`(`guestEmail`),
    PRIMARY KEY (`id`)
) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- AddForeignKey
ALTER TABLE `scans` ADD CONSTRAINT `scans_userId_fkey` FOREIGN KEY (`userId`) REFERENCES `users`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;
