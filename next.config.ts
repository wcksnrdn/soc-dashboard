import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // better-sqlite3 adalah native module (.node) — jangan di-bundle oleh Turbopack/webpack,
  // biarkan di-require langsung di runtime Node.
  serverExternalPackages: ["better-sqlite3"],
};

export default nextConfig;
