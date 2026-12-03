import { defineConfig } from "@playwright/test";

// BASE_URL la entrega fortress-preview (URL del preview) o queda en local.
// Si el preview está protegido por Vercel Authentication, se usa el secreto de bypass para automatización.
const bypass = process.env.VERCEL_AUTOMATION_BYPASS_SECRET;

export default defineConfig({
  testDir: "tests/e2e",
  use: {
    baseURL: process.env.BASE_URL ?? "http://localhost:3000",
    extraHTTPHeaders: bypass ? { "x-vercel-protection-bypass": bypass } : {},
  },
  reporter: [["list"], ["json", { outputFile: "test-results/e2e.json" }]],
});
