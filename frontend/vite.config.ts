import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import tailwind from "@tailwindcss/vite";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  const target = new URL(env.VITE_API_BASE_URL || "http://127.0.0.1:8001");
  if (
    !["http:", "https:"].includes(target.protocol) ||
    target.username ||
    target.password
  ) {
    throw new Error(
      "VITE_API_BASE_URL must be an HTTP origin without credentials",
    );
  }
  const proxy = {
    "/api/v1": { target: target.origin },
    "/health": { target: target.origin },
    "/docs": { target: target.origin },
    "/openapi.json": { target: target.origin },
  };
  return {
    plugins: [react(), tailwind()],
    server: { host: "127.0.0.1", strictPort: true, proxy },
    preview: { host: "127.0.0.1", strictPort: true, proxy },
  };
});
