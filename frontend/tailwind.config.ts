import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        canvas: "#0B0F14",
        surface: "#111720",
        "surface-elevated": "#161E2A",
        borderline: "#1F2A3A",
        ink: "#F1F5F9",
        "ink-muted": "#94A3B8",
        accent: "#10B981",
        "accent-hover": "#059669",
        cyan: "#06B6D4",
      },
      fontFamily: {
        sans: ["var(--font-inter)", "system-ui", "sans-serif"],
        mono: ["var(--font-mono)", "ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [],
};

export default config;
