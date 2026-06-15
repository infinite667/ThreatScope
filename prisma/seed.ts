import { PrismaClient, Role } from '@prisma/client';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

async function main() {
  console.log('🌱 Seeding ThreatScope database...');

  // Create default admin account
  const adminPassword = await bcrypt.hash('YOUR_ADMIN_PASSWORD_HERE', 12);
  const admin = await prisma.user.upsert({
    where: { email: 'admin@threatscope.local' },
    update: {},
    create: {
      name: 'ThreatScope Admin',
      email: 'admin@threatscope.local',
      password: adminPassword,
      role: Role.ADMIN,
    },
  });
  console.log(`✅ Admin created: ${admin.email}`);

  // Create a demo user
  const userPassword = await bcrypt.hash('YOUR_USER_PASSWORD_HERE', 12);
  const user = await prisma.user.upsert({
    where: { email: 'demo@threatscope.local' },
    update: {},
    create: {
      name: 'Demo User',
      email: 'demo@threatscope.local',
      password: userPassword,
      role: Role.USER,
    },
  });
  console.log(`✅ Demo user created: ${user.email}`);

  console.log('\n🎉 Seed complete!');
  console.log('─────────────────────────────────────');
  console.log(`Admin login:  admin@threatscope.local / YOUR_ADMIN_PASSWORD_HERE`);
  console.log(`User login:   demo@threatscope.local  / YOUR_USER_PASSWORD_HERE`);
  console.log('─────────────────────────────────────');
  console.log('⚠️  IMPORTANT: Change these passwords immediately after first login!');
}

main()
  .catch(console.error)
  .finally(() => prisma.$disconnect());
