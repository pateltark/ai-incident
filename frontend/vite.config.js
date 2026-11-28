import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Local dev: localhost:8000. In Docker, compose sets API_TARGET=http://backend:8000
const target = process.env.API_TARGET || "http://localhost:8000";
const proxy = { "/api": target };

export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy },
  preview: { host: true, port: 5173, allowedHosts: true, proxy },
});