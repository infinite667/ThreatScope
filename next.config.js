/** @type {import('next').NextConfig} */
const nextConfig = {
  // Skip type-checking and linting during build on shared hosting
  // (devDependencies like @types/* are not installed in production)
  typescript: {
    ignoreBuildErrors: true,
  },
  eslint: {
    ignoreDuringBuilds: true,
  },
  experimental: {
      cpus: 1,
    serverActions: {
      bodySizeLimit: '10mb',
    },
  },
}

module.exports = nextConfig
