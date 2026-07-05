/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      fontFamily: {
        sans: ['"IBM Plex Sans"', "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "SFMono-Regular", "monospace"],
        display: ['"Chivo"', '"IBM Plex Sans"', "sans-serif"],
      },
      colors: {
        // Surface katmanları — düz gray yerine hafif mavi-gri tonlu derinlik
        surface: {
          0: "#080b11", // en arka (body)
          1: "#0c1018", // panel
          2: "#11161f", // kart
          3: "#161c27", // yükseltilmiş / hover
          border: "#1f2733",
        },
        brand: {
          50: "#eff6ff",
          100: "#dbeafe",
          400: "#60a5fa",
          500: "#3b82f6",
          600: "#2563eb",
          700: "#1d4ed8",
          900: "#1e3a5f",
        },
        danger: { 400: "#f87171", 500: "#ef4444", 700: "#b91c1c" },
        warn:   { 400: "#fbbf24", 500: "#f59e0b", 700: "#b45309" },
        ok:     { 400: "#4ade80", 500: "#22c55e", 700: "#15803d" },
      },
      boxShadow: {
        card: "0 1px 2px rgba(0,0,0,0.4), 0 4px 16px -8px rgba(0,0,0,0.5)",
        elevated: "0 8px 32px -12px rgba(0,0,0,0.7)",
        glow: "0 0 0 1px rgba(59,130,246,0.3), 0 0 24px -6px rgba(59,130,246,0.35)",
      },
      keyframes: {
        "fade-in": { from: { opacity: 0, transform: "translateY(4px)" }, to: { opacity: 1, transform: "translateY(0)" } },
        "slide-up": { from: { opacity: 0, transform: "translateY(12px)" }, to: { opacity: 1, transform: "translateY(0)" } },
        "pulse-ring": { "0%": { boxShadow: "0 0 0 0 rgba(34,197,94,0.4)" }, "70%": { boxShadow: "0 0 0 6px rgba(34,197,94,0)" }, "100%": { boxShadow: "0 0 0 0 rgba(34,197,94,0)" } },
      },
      animation: {
        "fade-in": "fade-in 0.3s ease-out",
        "slide-up": "slide-up 0.35s cubic-bezier(0.16,1,0.3,1)",
        "pulse-ring": "pulse-ring 2s infinite",
      },
    },
  },
  plugins: [],
}
