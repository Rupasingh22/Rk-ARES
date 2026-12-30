/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        // Primary Graphite Black + Emerald Green theme tokens
        obsidian: {
          950: '#0b0f0e',
          900: '#101614',
          850: '#151d1a',
          800: '#1c2622',
          750: '#212e29',
        },
        graphite: {
          bg: '#0b0f0e',
          sidebar: '#101614',
          card: '#151d1a',
          elevated: '#1c2622',
          hover: '#212e29',
          border: '#2b3933',
        },
        border: {
          subtle: 'rgba(43, 57, 51, 0.72)',
          default: '#2b3933',
          strong: 'rgba(16, 185, 129, 0.48)',
        },
        accent: {
          blue: '#10b981',     // mapped to emerald primary for clean global transition
          cyan: '#34d399',     // mapped to emerald soft accent
          violet: '#22c55e',   // mapped to success green accent
          emerald: '#10b981',
          emeraldHover: '#059669',
          emeraldSoft: '#34d399',
        },
        txt: {
          primary: '#f3f7f5',
          secondary: '#a6b5ae',
          muted: '#75877e',
        },
        severity: {
          critical: '#ef4444',
          high: '#f97316',
          medium: '#eab308',
          low: '#60a5fa',
          info: '#34d399',
        },
        status: {
          healthy: '#22c55e',
          degraded: '#eab308',
          offline: '#ef4444',
        },
      },
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace'],
      },
      boxShadow: {
        panel: '0 1px 2px rgba(0, 0, 0, 0.45), 0 10px 26px -14px rgba(0, 0, 0, 0.65)',
        elevated: '0 14px 34px -12px rgba(0, 0, 0, 0.8), 0 0 0 1px rgba(43, 57, 51, 0.85)',
        focus: '0 0 0 2px rgba(16, 185, 129, 0.45)',
      },
      borderRadius: {
        panel: '0.75rem',
        control: '0.5rem',
      },
    },
  },
  plugins: [],
}
