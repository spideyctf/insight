/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        // Matte Black and Silver Premium Theme
        matte: {
          black: "#111111",      // Deep matte black
          dark: "#1a1a1a",       // Slightly lighter for cards/elevated surfaces
          silver: "#b0b0b0",     // Subdued silver
          "silver-muted": "#666666", // Low-contrast silver for borders
          white: "#f5f5f5",      // Off-white for text
        },
        // Cybersecurity neon colors (subdued for premium feel)
        neon: {
          green: "#00ff41",
          cyan: "#00d9ff",
          purple: "#7400b8",
          pink: "#ff006e",
          blue: "#0080ff",
          yellow: "#ffff00",
        },
        slate: {
          950: "#0a0a0a",
          900: "#0d1117",
          850: "#161b22",
          800: "#21262d",
          700: "#30363d",
          600: "#444c56",
        },
        cyan: {
          400: "#00d9ff",
          500: "#00d9ff",
          600: "#00a8cc",
        },
        emerald: {
          400: "#00ff41",
          500: "#00dd2f",
          600: "#00cc2f",
        },
        amber: {
          400: "#ffff00",
          500: "#ffed4e",
          600: "#ffd500",
        },
        red: {
          500: "#ff1744",
          600: "#dc143c",
          700: "#c41c3b",
        },
        orange: {
          400: "#ff6b35",
          500: "#ff5722",
          600: "#ff4500",
        },
        purple: {
          400: "#b537f2",
          500: "#7400b8",
          600: "#5a0095",
        },
        pink: {
          400: "#ff006e",
          500: "#ff0055",
          600: "#cc0055",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
      },
      boxShadow: {
        glow: "0 0 20px rgba(0, 217, 255, 0.5)",
        "glow-green": "0 0 20px rgba(0, 255, 65, 0.5)",
        "glow-pink": "0 0 20px rgba(255, 0, 110, 0.5)",
        "glow-purple": "0 0 20px rgba(116, 0, 184, 0.5)",
        "glow-red": "0 0 20px rgba(255, 23, 68, 0.5)",
      },
      keyframes: {
        fadeIn: {
          '0%': { opacity: '0', transform: 'translateY(10px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
        pulse: {
          '0%, 100%': { opacity: '1' },
          '50%': { opacity: '0.5' },
        },
      },
      animation: {
        fadeIn: 'fadeIn 0.5s ease-out forwards',
        pulse: 'pulse 2s cubic-bezier(0.4, 0, 0.6, 1) infinite',
      },
      scale: {
        '102': '1.02',
      },
    },
  },
  plugins: [],
}
