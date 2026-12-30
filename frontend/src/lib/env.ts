export const env = {
  appName: (import.meta.env.VITE_APP_NAME as string | undefined) || 'RK-ARES',
  apiBaseUrl: ((import.meta.env.VITE_API_BASE_URL as string | undefined) || '').replace(/\/+$/, ''),
  mode: import.meta.env.MODE,
} as const
