import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Vite is the build tool that runs the React app during development
// (fast reload on save) and bundles it for production later.
// We're using Vite instead of Create React App because CRA is no longer
// actively maintained; Vite is the current standard, faster, and simpler
// to configure.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
  },
});
