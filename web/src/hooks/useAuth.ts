import { useState, useCallback } from 'react'
import { authAPI, kerberosAPI, meAPI } from '../api/client'

interface AuthState {
  token: string | null
  role: string | null
  screens: string[]
}

function readScreens(): string[] {
  try {
    return JSON.parse(localStorage.getItem('dlp_screens') ?? '[]')
  } catch {
    return []
  }
}

async function loadProfile() {
  try {
    const { data } = await meAPI.get()
    localStorage.setItem('dlp_screens', JSON.stringify(data.screens ?? []))
    localStorage.setItem('dlp_role', data.role)
    localStorage.setItem('dlp_user', data.username)
  } catch {
    localStorage.setItem('dlp_screens', '[]')
  }
}

export function useAuth() {
  const [state, setState] = useState<AuthState>(() => ({
    token: localStorage.getItem('dlp_token'),
    role: localStorage.getItem('dlp_role'),
    screens: readScreens(),
  }))

  const login = useCallback(async (username: string, password: string) => {
    const { data } = await authAPI.login(username, password)
    localStorage.setItem('dlp_token', data.access_token)
    localStorage.setItem('dlp_refresh', data.refresh_token)
    localStorage.setItem('dlp_role', data.role)
    await loadProfile()
    setState({ token: data.access_token, role: localStorage.getItem('dlp_role'), screens: readScreens() })
    return data
  }, [])

  const kerberosLogin = useCallback(async () => {
    const { data } = await kerberosAPI.login()
    localStorage.setItem('dlp_token', data.access_token)
    localStorage.setItem('dlp_refresh', data.refresh_token)
    localStorage.setItem('dlp_role', data.role)
    await loadProfile()
    setState({ token: data.access_token, role: localStorage.getItem('dlp_role'), screens: readScreens() })
    return data
  }, [])

  const logout = useCallback(async () => {
    try { await authAPI.logout() } catch { /* sunucu erişilemese de yerel oturum kapanır */ }
    ;['dlp_token', 'dlp_refresh', 'dlp_role', 'dlp_screens', 'dlp_user'].forEach((k) => localStorage.removeItem(k))
    setState({ token: null, role: null, screens: [] })
    window.location.href = '/login'
  }, [])

  const hasScreen = useCallback(
    (screen: string) => state.role === 'admin' || state.screens.includes(screen),
    [state.role, state.screens],
  )

  return {
    isAuthenticated: !!state.token,
    role: state.role,
    isAdmin: state.role === 'admin',
    screens: state.screens,
    hasScreen,
    login,
    kerberosLogin,
    logout,
  }
}
