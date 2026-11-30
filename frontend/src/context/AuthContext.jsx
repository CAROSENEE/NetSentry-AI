import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { api, getToken, onUnauthorized, setToken } from '../services/api'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(!!getToken())

  const clear = useCallback(() => { setToken(null); setUser(null) }, [])

  useEffect(() => {
    onUnauthorized(clear)
    if (!getToken()) return
    api.me().then(setUser).catch(clear).finally(() => setLoading(false))
  }, [clear])

  const finish = (data) => { setToken(data.access_token); setUser(data.user); return data.user }
  const login = async (email, password) => finish(await api.login({ email, password }))
  const register = async (email, username, password) => finish(await api.register({ email, username, password }))
  const logout = async () => { try { await api.logout() } catch { /* token may already be invalid */ } clear() }

  const value = useMemo(() => ({ user, loading, login, register, logout }), [user, loading]) // eslint-disable-line react-hooks/exhaustive-deps
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export const useAuth = () => useContext(AuthContext)
