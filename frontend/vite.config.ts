import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// In development the API runs separately, on port 8000 unless PACKSENTRY_API says otherwise.
export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/api": process.env.PACKSENTRY_API ?? "http://127.0.0.1:8000" } },
});
