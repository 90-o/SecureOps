
import { useCallback, useEffect, useState } from 'react'
import axios from 'axios'
import {
  Shield,
  LayoutDashboard,
  Server,
  Bug,
  ClipboardList,
  LogOut,
  Bell,
  Activity,
  AlertTriangle,
  CheckCircle2,
  ShieldAlert,
  RefreshCw,
  Plus,
  Trash2,
  X,
  Monitor,
  Search
} from 'lucide-react'

import './App.css'

const API = 'http://127.0.0.1:8000/api/v1'

const emptyAsset = {
  name: '',
  asset_type: 'server',
  hostname: '',
  ip_address: '',
  owner: '',
  description: '',
  status: 'active'
}

const emptyVulnerability = {
  title: '',
  description: '',
  severity: 'medium',
  status: 'open',
  cve_id: '',
  asset_id: ''
}

const severityOptions = ['low', 'medium', 'high', 'critical']
const statusOptions = ['open', 'in_progress', 'resolved', 'accepted']

const allowedRoles = ['admin', 'analyst', 'viewer']

// Authorization headers
function getAuthConfig(token) {
  return {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/json'
    }
  }
}

// Error handling
function getErrorMessage(err, fallback) {
  const detail = err.response?.data?.detail

  if (typeof detail === 'string') {
    return detail
  }

  if (Array.isArray(detail)) {
    return detail.map((item) => item.msg).join(', ')
  }

  if (err.response) {
    return `${fallback} (HTTP ${err.response.status})`
  }

  if (err.request) {
    return `${fallback} Cannot connect to the API. Check that FastAPI is running.`
  }

  return err.message || fallback
}

function App() {
  // =========================
  // AUTHENTICATION
  // =========================

  const [token, setToken] = useState(
    () => localStorage.getItem('secureops_token')
  )

  const [currentUser, setCurrentUser] = useState(null)

  const [userLoading, setUserLoading] = useState(
    () => Boolean(localStorage.getItem('secureops_token'))
  )

  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')

  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  // =========================
  // ROLE-BASED PERMISSIONS
  // =========================

  const role = currentUser?.role

  const isAdmin = role === 'admin'
  const isAnalyst = role === 'analyst'
  const isViewer = role === 'viewer'

  const canCreateAsset = isAdmin
  const canDeleteAsset = isAdmin

  const canCreateVulnerability = isAdmin || isAnalyst
  const canUpdateVulnerability = isAdmin || isAnalyst

  const canViewAuditLogs = isAdmin

  // =========================
  // APPLICATION DATA
  // =========================

  const [dashboard, setDashboard] = useState(null)
  const [assets, setAssets] = useState([])
  const [vulnerabilities, setVulnerabilities] = useState([])
  const [auditLogs, setAuditLogs] = useState([])

  const [activePage, setActivePage] = useState('Overview')

  // =========================
  // ASSET FORM
  // =========================

  const [showAssetForm, setShowAssetForm] = useState(false)

  const [assetForm, setAssetForm] = useState({
    ...emptyAsset
  })

  const [assetSearch, setAssetSearch] = useState('')
  const [savingAsset, setSavingAsset] = useState(false)

  // =========================
  // VULNERABILITY FORM
  // =========================

  const [showVulnerabilityForm, setShowVulnerabilityForm] =
    useState(false)

  const [vulnerabilityForm, setVulnerabilityForm] = useState({
    ...emptyVulnerability
  })

  const [vulnerabilitySearch, setVulnerabilitySearch] = useState('')
  const [savingVulnerability, setSavingVulnerability] = useState(false)

  const [auditSearch, setAuditSearch] = useState('')

  // =========================
  // LOGOUT
  // =========================

  const logout = useCallback(() => {
    localStorage.removeItem('secureops_token')

    setToken(null)
    setCurrentUser(null)

    setDashboard(null)
    setAssets([])
    setVulnerabilities([])
    setAuditLogs([])

    setPassword('')
    setError('')

    setLoading(false)
    setUserLoading(false)

    setActivePage('Overview')

    setShowAssetForm(false)
    setShowVulnerabilityForm(false)

    setAssetForm({ ...emptyAsset })
    setVulnerabilityForm({ ...emptyVulnerability })

    setAssetSearch('')
    setVulnerabilitySearch('')
    setAuditSearch('')
  }, [])

  // =========================
  // LOGIN
  // =========================

  const login = async (e) => {
    e.preventDefault()

    setError('')
    setLoading(true)

    try {
      const form = new URLSearchParams()

      form.append('username', email.trim())
      form.append('password', password)

      const response = await axios.post(
        `${API}/auth/login`,
        form,
        {
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json'
          }
        }
      )

      const accessToken = response.data?.access_token

      if (!accessToken) {
        throw new Error(
          'The login response did not contain an access token.'
        )
      }

      localStorage.setItem('secureops_token', accessToken)

      setCurrentUser(null)
      setUserLoading(true)

      setToken(accessToken)

      setPassword('')
      setError('')
      setActivePage('Overview')
    } catch (err) {
      console.error('Login error:', err)

      setError(getErrorMessage(err, 'Login failed.'))
    } finally {
      setLoading(false)
    }
  }

  // =========================
  // CURRENT USER
  // =========================

  const fetchCurrentUser = useCallback(async () => {
    if (!token) {
      setCurrentUser(null)
      setUserLoading(false)
      return
    }

    try {
      setUserLoading(true)

      const response = await axios.get(
        `${API}/auth/me`,
        getAuthConfig(token)
      )

      const user = response.data

      if (!user?.id || !user?.role) {
        throw new Error(
          'Invalid user information returned by the API.'
        )
      }

      if (!allowedRoles.includes(user.role)) {
        throw new Error('Unknown user role.')
      }

      setCurrentUser(user)
      setError('')
    } catch (err) {
      console.error('Current user loading error:', err)

      if (err.response?.status === 401) {
        logout()
      } else {
        setCurrentUser(null)

        setError(
          getErrorMessage(
            err,
            'Could not load user information.'
          )
        )
      }
    } finally {
      setUserLoading(false)
    }
  }, [token, logout])

  // Load authenticated user after login or refresh
  useEffect(() => {
    if (token) {
      fetchCurrentUser()
    } else {
      setCurrentUser(null)
      setUserLoading(false)
    }
  }, [token, fetchCurrentUser])

  // =========================
  // DASHBOARD API
  // =========================

  const fetchDashboard = useCallback(async () => {
    if (!token) return

    try {
      const response = await axios.get(
        `${API}/dashboard`,
        getAuthConfig(token)
      )

      const data = response.data

      const requiredFields = [
        'total_assets',
        'total_vulnerabilities',
        'critical_vulnerabilities',
        'high_vulnerabilities',
        'open_vulnerabilities',
        'resolved_vulnerabilities'
      ]

      const validResponse =
        data &&
        requiredFields.every(
          (field) => Number.isFinite(Number(data[field]))
        )

      if (!validResponse) {
        throw new Error(
          'The dashboard API returned an invalid response.'
        )
      }

      setDashboard(data)
    } catch (err) {
      console.error('Dashboard loading error:', err)

      if (err.response?.status === 401) {
        logout()
      } else {
        setError(
          getErrorMessage(
            err,
            'Could not load dashboard data.'
          )
        )
      }
    }
  }, [token, logout])

  // =========================
  // ASSETS API
  // =========================

  const fetchAssets = useCallback(async () => {
    if (!token) return

    try {
      setLoading(true)

      const response = await axios.get(
        `${API}/assets`,
        getAuthConfig(token)
      )

      setAssets(
        Array.isArray(response.data) ? response.data : []
      )
    } catch (err) {
      console.error('Assets loading error:', err)

      if (err.response?.status === 401) {
        logout()
      } else {
        setError(
          getErrorMessage(err, 'Failed to load assets.')
        )
      }
    } finally {
      setLoading(false)
    }
  }, [token, logout])

  // Create asset - Admin only
  const createAsset = async (e) => {
    e.preventDefault()

    if (!canCreateAsset) {
      setError('You do not have permission to create assets.')
      return
    }

    setError('')
    setSavingAsset(true)

    try {
      await axios.post(
        `${API}/assets`,
        {
          ...assetForm,
          name: assetForm.name.trim(),
          hostname: assetForm.hostname.trim() || null,
          ip_address: assetForm.ip_address.trim() || null,
          owner: assetForm.owner.trim() || null,
          description: assetForm.description.trim() || null
        },
        getAuthConfig(token)
      )

      setAssetForm({ ...emptyAsset })
      setShowAssetForm(false)

      await fetchAssets()
      await fetchDashboard()
    } catch (err) {
      console.error('Create asset error:', err)

      setError(
        getErrorMessage(err, 'Failed to create asset.')
      )
    } finally {
      setSavingAsset(false)
    }
  }

  // Delete asset - Admin only
  const deleteAsset = async (id) => {
    if (!canDeleteAsset) {
      setError('You do not have permission to delete assets.')
      return
    }

    const confirmed = window.confirm(
      'Are you sure you want to delete this asset?'
    )

    if (!confirmed) return

    setError('')

    try {
      await axios.delete(
        `${API}/assets/${id}`,
        getAuthConfig(token)
      )

      await fetchAssets()
      await fetchDashboard()
    } catch (err) {
      console.error('Delete asset error:', err)

      setError(
        getErrorMessage(
          err,
          'Failed to delete asset. It may be linked to vulnerabilities.'
        )
      )
    }
  }

  // =========================
  // VULNERABILITIES API
  // =========================

  const fetchVulnerabilities = useCallback(async () => {
    if (!token) return

    try {
      setLoading(true)

      const response = await axios.get(
        `${API}/vulnerabilities`,
        getAuthConfig(token)
      )

      setVulnerabilities(
        Array.isArray(response.data) ? response.data : []
      )
    } catch (err) {
      console.error('Vulnerabilities loading error:', err)

      if (err.response?.status === 401) {
        logout()
      } else {
        setError(
          getErrorMessage(
            err,
            'Failed to load vulnerabilities.'
          )
        )
      }
    } finally {
      setLoading(false)
    }
  }, [token, logout])

  // Create vulnerability - Admin and Analyst
  const createVulnerability = async (e) => {
    e.preventDefault()

    if (!canCreateVulnerability) {
      setError(
        'You do not have permission to create vulnerabilities.'
      )
      return
    }

    setError('')

    if (!vulnerabilityForm.asset_id) {
      setError('Please select an asset.')
      return
    }

    setSavingVulnerability(true)

    try {
      await axios.post(
        `${API}/vulnerabilities`,
        {
          title: vulnerabilityForm.title.trim(),
          description:
            vulnerabilityForm.description.trim() || null,
          severity: vulnerabilityForm.severity,
          status: vulnerabilityForm.status,
          cve_id: vulnerabilityForm.cve_id.trim() || null,
          asset_id: Number(vulnerabilityForm.asset_id)
        },
        getAuthConfig(token)
      )

      setVulnerabilityForm({ ...emptyVulnerability })
      setShowVulnerabilityForm(false)

      await fetchVulnerabilities()
      await fetchDashboard()

      if (canViewAuditLogs) {
        await fetchAuditLogs()
      }
    } catch (err) {
      console.error('Create vulnerability error:', err)

      setError(
        getErrorMessage(
          err,
          'Failed to create vulnerability.'
        )
      )
    } finally {
      setSavingVulnerability(false)
    }
  }

  // Update vulnerability - Admin and Analyst
  const updateVulnerability = async (id, changes) => {
    if (!canUpdateVulnerability) {
      setError(
        'You do not have permission to update vulnerabilities.'
      )
      return
    }

    setError('')

    try {
      await axios.patch(
        `${API}/vulnerabilities/${id}`,
        changes,
        getAuthConfig(token)
      )

      await fetchVulnerabilities()
      await fetchDashboard()

      if (canViewAuditLogs) {
        await fetchAuditLogs()
      }
    } catch (err) {
      console.error('Update vulnerability error:', err)

      setError(
        getErrorMessage(
          err,
          'Failed to update vulnerability.'
        )
      )

      await fetchVulnerabilities()
    }
  }

  // =========================
  // AUDIT LOGS API
  // =========================

  const fetchAuditLogs = useCallback(async () => {
    if (!token || !canViewAuditLogs) return

    try {
      setLoading(true)

      const response = await axios.get(
        `${API}/audit-logs`,
        getAuthConfig(token)
      )

      setAuditLogs(
        Array.isArray(response.data) ? response.data : []
      )
    } catch (err) {
      console.error('Audit logs loading error:', err)

      if (err.response?.status === 401) {
        logout()
      } else {
        setError(
          getErrorMessage(
            err,
            'Failed to load audit logs.'
          )
        )
      }
    } finally {
      setLoading(false)
    }
  }, [token, canViewAuditLogs, logout])

  // =========================
  // AUTOMATIC DATA LOADING
  // =========================

  // Dashboard
  useEffect(() => {
    if (token && currentUser) {
      fetchDashboard()
    }
  }, [token, currentUser, fetchDashboard])

  // Assets
  useEffect(() => {
    if (
      token &&
      currentUser &&
      (activePage === 'Assets' ||
        activePage === 'Vulnerabilities')
    ) {
      fetchAssets()
    }
  }, [
    token,
    currentUser,
    activePage,
    fetchAssets
  ])

  // Vulnerabilities
  useEffect(() => {
    if (
      token &&
      currentUser &&
      activePage === 'Vulnerabilities'
    ) {
      fetchVulnerabilities()
    }
  }, [
    token,
    currentUser,
    activePage,
    fetchVulnerabilities
  ])

  // Audit logs - Admin only
  useEffect(() => {
    if (
      token &&
      currentUser &&
      canViewAuditLogs &&
      activePage === 'Audit Logs'
    ) {
      fetchAuditLogs()
    }
  }, [
    token,
    currentUser,
    canViewAuditLogs,
    activePage,
    fetchAuditLogs
  ])

  // Redirect unauthorized users
  useEffect(() => {
    if (
      currentUser &&
      !canViewAuditLogs &&
      activePage === 'Audit Logs'
    ) {
      setActivePage('Overview')
      setError(
        'You do not have permission to access Audit Logs.'
      )
    }
  }, [
    currentUser,
    canViewAuditLogs,
    activePage
  ])

  // =========================
  // LOGIN SCREEN
  // =========================

  if (!token) {
    return (
      <div className="login-page">
        <form className="login-card" onSubmit={login}>
          <div className="brand-icon">
            <Shield size={32} />
          </div>

          <h1>SecureOps</h1>

          <p className="subtitle">
            Security Operations Platform
          </p>

          <label htmlFor="email">Email address</label>

          <input
            id="email"
            type="email"
            placeholder="admin@example.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />

          <label htmlFor="password">Password</label>

          <input
            id="password"
            type="password"
            placeholder="Enter your password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />

          {error && <div className="error">{error}</div>}

          <button
            className="primary-btn"
            type="submit"
            disabled={loading}
          >
            {loading ? 'Signing in...' : 'Sign in'}
          </button>

          <p className="login-footer">
            Protected access · SecureOps API
          </p>
        </form>
      </div>
    )
  }

  // =========================
  // USER LOADING SCREEN
  // =========================

  if (userLoading) {
    return (
      <div className="login-page">
        <div className="login-card">
          <div className="brand-icon">
            <Shield size={32} />
          </div>

          <h1>SecureOps</h1>

          <p className="subtitle">
            Loading your account and permissions...
          </p>
        </div>
      </div>
    )
  }

  // =========================
  // USER VERIFICATION ERROR
  // =========================

  if (!currentUser) {
    return (
      <div className="login-page">
        <div className="login-card">
          <div className="brand-icon">
            <Shield size={32} />
          </div>

          <h1>SecureOps</h1>

          <p className="subtitle">
            Could not verify your account.
          </p>

          {error && <div className="error">{error}</div>}

          <button
            className="primary-btn"
            onClick={fetchCurrentUser}
          >
            Retry
          </button>

          <button
            className="cancel-btn"
            onClick={logout}
          >
            Sign out
          </button>
        </div>
      </div>
    )
  }

  // =========================
  // DASHBOARD STATISTICS
  // =========================

  const stats = dashboard
    ? [
        {
          label: 'Total Assets',
          value: dashboard.total_assets,
          icon: Server,
          color: 'blue'
        },
        {
          label: 'Total Vulnerabilities',
          value: dashboard.total_vulnerabilities,
          icon: Bug,
          color: 'purple'
        },
        {
          label: 'Critical Vulnerabilities',
          value: dashboard.critical_vulnerabilities,
          icon: ShieldAlert,
          color: 'red'
        },
        {
          label: 'High Vulnerabilities',
          value: dashboard.high_vulnerabilities,
          icon: AlertTriangle,
          color: 'orange'
        },
        {
          label: 'Open Vulnerabilities',
          value: dashboard.open_vulnerabilities,
          icon: Activity,
          color: 'yellow'
        },
        {
          label: 'Resolved Vulnerabilities',
          value: dashboard.resolved_vulnerabilities,
          icon: CheckCircle2,
          color: 'green'
        }
      ]
    : []

  // Navigation
  const navItems = [
    { name: 'Overview', icon: LayoutDashboard },
    { name: 'Assets', icon: Server },
    { name: 'Vulnerabilities', icon: Bug },
    ...(canViewAuditLogs
      ? [{ name: 'Audit Logs', icon: ClipboardList }]
      : [])
  ]

  // Filter assets
  const filteredAssets = assets.filter((asset) => {
    const search = assetSearch.toLowerCase()

    return (
      asset.name?.toLowerCase().includes(search) ||
      asset.hostname?.toLowerCase().includes(search) ||
      asset.ip_address?.toLowerCase().includes(search) ||
      asset.asset_type?.toLowerCase().includes(search)
    )
  })

  // Filter vulnerabilities
  const filteredVulnerabilities = vulnerabilities.filter((item) => {
    const search = vulnerabilitySearch.toLowerCase()

    const asset = assets.find(
      (a) => Number(a.id) === Number(item.asset_id)
    )

    return (
      item.title?.toLowerCase().includes(search) ||
      item.description?.toLowerCase().includes(search) ||
      item.cve_id?.toLowerCase().includes(search) ||
      item.severity?.toLowerCase().includes(search) ||
      item.status?.toLowerCase().includes(search) ||
      asset?.name?.toLowerCase().includes(search)
    )
  })

  // Filter audit logs
  const filteredAuditLogs = auditLogs.filter((log) => {
    const search = auditSearch.toLowerCase()

    return (
      String(log.id ?? '').includes(search) ||
      String(log.user_id ?? '').includes(search) ||
      String(log.entity_id ?? '').includes(search) ||
      log.action?.toLowerCase().includes(search) ||
      log.entity_type?.toLowerCase().includes(search) ||
      log.details?.toLowerCase().includes(search)
    )
  })

  // Get asset name
  const getAssetName = (assetId) => {
    const asset = assets.find(
      (item) => Number(item.id) === Number(assetId)
    )

    return asset
      ? asset.name
      : `Asset #${assetId}`
  }

  // Format date
  const formatDate = (dateValue) => {
    if (!dateValue) return '—'

    const date = new Date(dateValue)

    if (Number.isNaN(date.getTime())) {
      return '—'
    }

    return date.toLocaleString()
  }

  // Refresh current page
  const refreshCurrentPage = async () => {
    setError('')

    if (activePage === 'Overview') {
      await fetchDashboard()
    } else if (activePage === 'Assets') {
      await fetchAssets()
    } else if (activePage === 'Vulnerabilities') {
      await fetchAssets()
      await fetchVulnerabilities()
    } else if (
      activePage === 'Audit Logs' &&
      canViewAuditLogs
    ) {
      await fetchAuditLogs()
    }
  }

  // =========================
  // MAIN APPLICATION
  // =========================

  return (
    <div className="app-layout">

      {/* SIDEBAR */}

      <aside className="sidebar">

        <div className="brand">
          <div className="brand-icon small">
            <Shield size={23} />
          </div>

          <span>
            Secure<span className="brand-accent">Ops</span>
          </span>
        </div>

        <p className="nav-heading">WORKSPACE</p>

        <nav>
          {navItems.map((item) => (
            <button
              key={item.name}
              className={`nav-item ${
                activePage === item.name ? 'active' : ''
              }`}
              onClick={() => {
                setActivePage(item.name)
                setError('')
              }}
            >
              <item.icon size={19} />
              {item.name}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">

          <div className="system-status">
            <span className="status-dot" />
            API Connected
          </div>

          <button
            className="nav-item logout"
            onClick={logout}
          >
            <LogOut size={19} />
            Sign out
          </button>

        </div>

      </aside>

      {/* MAIN CONTENT */}

      <main className="main-content">

        {/* TOPBAR */}

        <header className="topbar">

          <div>
            <span className="breadcrumb">
              Workspace /
            </span>

            <strong>{activePage}</strong>
          </div>

          <div className="topbar-actions">

            <button
              className="icon-btn"
              title="Refresh"
              onClick={refreshCurrentPage}
            >
              <RefreshCw size={18} />
            </button>

            <button
              className="icon-btn"
              title="Notifications"
            >
              <Bell size={18} />
            </button>

            <div
              className="avatar"
              title={`${currentUser.full_name || currentUser.email} - ${role}`}
            >
              {(currentUser.full_name || currentUser.email || 'U')
                .charAt(0)
                .toUpperCase()}
            </div>

            <div className="user-info">
              <strong>
                {currentUser.full_name || currentUser.email}
              </strong>

              <small>
                {role?.toUpperCase()}
              </small>
            </div>

          </div>

        </header>

        <section className="page-content">

          {/* PAGE HEADING */}

          <div className="page-heading">

            <div>
              <p className="eyebrow">
                SECURITY OVERVIEW
              </p>

              <h1>{activePage}</h1>

              <p className="muted">
                Monitor and manage your security infrastructure.
              </p>
            </div>

            {activePage === 'Overview' && (
              <button
                className="refresh-btn"
                onClick={fetchDashboard}
              >
                <RefreshCw size={16} />
                Refresh data
              </button>
            )}

            {/* ADMIN: ADD ASSET */}

            {activePage === 'Assets' && canCreateAsset && (
              <button
                className="refresh-btn add-asset-btn"
                onClick={() => {
                  setAssetForm({ ...emptyAsset })
                  setShowAssetForm(true)
                  setError('')
                }}
              >
                <Plus size={17} />
                Add Asset
              </button>
            )}

            {/* ADMIN / ANALYST: ADD VULNERABILITY */}

            {activePage === 'Vulnerabilities' &&
              canCreateVulnerability && (
                <button
                  className="refresh-btn add-asset-btn"
                  onClick={() => {
                    setVulnerabilityForm({
                      ...emptyVulnerability,
                      asset_id: assets[0]?.id?.toString() || ''
                    })

                    setShowVulnerabilityForm(true)
                    setError('')
                  }}
                >
                  <Plus size={17} />
                  Add Vulnerability
                </button>
              )}

            {/* ADMIN: AUDIT LOGS REFRESH */}

            {activePage === 'Audit Logs' &&
              canViewAuditLogs && (
                <button
                  className="refresh-btn"
                  onClick={fetchAuditLogs}
                  disabled={loading}
                >
                  <RefreshCw size={16} />
                  Refresh Logs
                </button>
              )}

          </div>

          {error && (
            <div className="error">
              {error}
            </div>
          )}

          {loading && (
            <p className="loading-text">
              Loading data...
            </p>
          )}

          {/* ========================= */}
          {/* OVERVIEW */}
          {/* ========================= */}

          {activePage === 'Overview' && (
            <>
              <div className="section-title">
                <h2>Security Metrics</h2>
                <span>Live API data</span>
              </div>

              <div className="stats-grid">

                {stats.map((stat) => (
                  <div
                    className="stat-card"
                    key={stat.label}
                  >
                    <div className={`stat-icon ${stat.color}`}>
                      <stat.icon size={21} />
                    </div>

                    <p>{stat.label}</p>

                    <strong>{stat.value}</strong>

                    <span className="stat-caption">
                      Current database count
                    </span>
                  </div>
                ))}

                {!dashboard && !loading && (
                  <p className="muted">
                    Dashboard data is not available.
                  </p>
                )}

              </div>

              <div className="bottom-grid">

                <div className="panel">

                  <div className="panel-heading">
                    <h2>System Status</h2>

                    <span className="status-label">
                      Operational
                    </span>
                  </div>

                  <div className="status-row">
                    <Activity size={20} />

                    <div>
                      <strong>Backend API</strong>
                      <p>FastAPI service</p>
                    </div>

                    <span className="status-dot" />
                  </div>

                  <div className="status-row">
                    <Server size={20} />

                    <div>
                      <strong>Database</strong>
                      <p>SQL Server</p>
                    </div>

                    <span className="status-dot" />
                  </div>

                </div>

                <div className="panel">

                  <div className="panel-heading">
                    <h2>Security Summary</h2>
                  </div>

                  <div className="summary-row">
                    <span>Resolved vulnerabilities</span>

                    <strong className="green-text">
                      {dashboard?.resolved_vulnerabilities ?? '—'}
                    </strong>
                  </div>

                  <div className="summary-row">
                    <span>Open vulnerabilities</span>

                    <strong className="orange-text">
                      {dashboard?.open_vulnerabilities ?? '—'}
                    </strong>
                  </div>

                  <div className="summary-row">
                    <span>Critical vulnerabilities</span>

                    <strong className="red-text">
                      {dashboard?.critical_vulnerabilities ?? '—'}
                    </strong>
                  </div>

                </div>

              </div>
            </>
          )}

          {/* ========================= */}
          {/* ASSETS */}
          {/* ========================= */}

          {activePage === 'Assets' && (
            <div className="assets-section">

              <div className="assets-toolbar">

                <div className="assets-count">
                  <Server size={19} />

                  <span>
                    {assets.length} registered assets
                  </span>
                </div>

                <div className="asset-search">
                  <Search size={17} />

                  <input
                    type="search"
                    placeholder="Search assets..."
                    value={assetSearch}
                    onChange={(e) =>
                      setAssetSearch(e.target.value)
                    }
                  />
                </div>

              </div>

              {/* ADD ASSET FORM - ADMIN ONLY */}

              {canCreateAsset && showAssetForm && (
                <div className="asset-form-panel">

                  <div className="form-heading">

                    <div>
                      <h2>Add New Asset</h2>

                      <p className="muted">
                        Register a device or server.
                      </p>
                    </div>

                    <button
                      className="close-btn"
                      type="button"
                      onClick={() => setShowAssetForm(false)}
                    >
                      <X size={20} />
                    </button>

                  </div>

                  <form onSubmit={createAsset}>

                    <div className="asset-form-grid">

                      <div className="form-field">
                        <label>Asset name *</label>

                        <input
                          value={assetForm.name}
                          onChange={(e) =>
                            setAssetForm({
                              ...assetForm,
                              name: e.target.value
                            })
                          }
                          placeholder="Production Server"
                          required
                          maxLength={150}
                        />
                      </div>

                      <div className="form-field">
                        <label>Asset type *</label>

                        <select
                          value={assetForm.asset_type}
                          onChange={(e) =>
                            setAssetForm({
                              ...assetForm,
                              asset_type: e.target.value
                            })
                          }
                        >
                          <option value="server">Server</option>
                          <option value="workstation">Workstation</option>
                          <option value="laptop">Laptop</option>
                          <option value="network">Network Device</option>
                          <option value="database">Database</option>
                          <option value="cloud">Cloud Resource</option>
                          <option value="other">Other</option>
                        </select>
                      </div>

                      <div className="form-field">
                        <label>Hostname</label>

                        <input
                          value={assetForm.hostname}
                          onChange={(e) =>
                            setAssetForm({
                              ...assetForm,
                              hostname: e.target.value
                            })
                          }
                          placeholder="srv-prod-01"
                        />
                      </div>

                      <div className="form-field">
                        <label>IP address</label>

                        <input
                          value={assetForm.ip_address}
                          onChange={(e) =>
                            setAssetForm({
                              ...assetForm,
                              ip_address: e.target.value
                            })
                          }
                          placeholder="192.168.1.10"
                        />
                      </div>

                      <div className="form-field">
                        <label>Owner</label>

                        <input
                          value={assetForm.owner}
                          onChange={(e) =>
                            setAssetForm({
                              ...assetForm,
                              owner: e.target.value
                            })
                          }
                          placeholder="IT Department"
                        />
                      </div>

                      <div className="form-field">
                        <label>Status</label>

                        <select
                          value={assetForm.status}
                          onChange={(e) =>
                            setAssetForm({
                              ...assetForm,
                              status: e.target.value
                            })
                          }
                        >
                          <option value="active">Active</option>
                          <option value="inactive">Inactive</option>
                          <option value="maintenance">Maintenance</option>
                        </select>
                      </div>

                      <div className="form-field full-width">
                        <label>Description</label>

                        <textarea
                          value={assetForm.description}
                          onChange={(e) =>
                            setAssetForm({
                              ...assetForm,
                              description: e.target.value
                            })
                          }
                          placeholder="Asset description..."
                          rows={3}
                        />
                      </div>

                    </div>

                    <div className="form-actions">

                      <button
                        type="button"
                        className="cancel-btn"
                        onClick={() => setShowAssetForm(false)}
                      >
                        Cancel
                      </button>

                      <button
                        type="submit"
                        className="primary-btn form-submit"
                        disabled={savingAsset}
                      >
                        {savingAsset
                          ? 'Saving...'
                          : 'Save Asset'}
                      </button>

                    </div>

                  </form>

                </div>
              )}

              {/* ASSETS TABLE */}

              <div className="assets-table-panel">

                <div className="table-responsive">

                  <table className="assets-table">

                    <thead>
                      <tr>
                        <th>Asset</th>
                        <th>Type</th>
                        <th>Hostname</th>
                        <th>IP Address</th>
                        <th>Owner</th>
                        <th>Status</th>

                        {canDeleteAsset && (
                          <th>Action</th>
                        )}
                      </tr>
                    </thead>

                    <tbody>

                      {filteredAssets.map((asset) => (
                        <tr key={asset.id}>

                          <td>
                            <div className="asset-name-cell">

                              <div className="asset-table-icon">
                                <Monitor size={17} />
                              </div>

                              <div>
                                <strong>{asset.name}</strong>

                                <small>
                                  Asset #{asset.id}
                                </small>
                              </div>

                            </div>
                          </td>

                          <td>{asset.asset_type}</td>

                          <td>{asset.hostname || '—'}</td>

                          <td>{asset.ip_address || '—'}</td>

                          <td>{asset.owner || '—'}</td>

                          <td>
                            <span
                              className={`asset-status ${
                                asset.status === 'active'
                                  ? 'status-active'
                                  : 'status-inactive'
                              }`}
                            >
                              {asset.status}
                            </span>
                          </td>

                          {canDeleteAsset && (
                            <td>
                              <button
                                className="delete-btn"
                                title="Delete asset"
                                onClick={() =>
                                  deleteAsset(asset.id)
                                }
                              >
                                <Trash2 size={17} />
                              </button>
                            </td>
                          )}

                        </tr>
                      ))}

                      {filteredAssets.length === 0 &&
                        !loading && (
                          <tr>
                            <td
                              colSpan={canDeleteAsset ? 7 : 6}
                              className="empty-table"
                            >
                              No assets found.
                            </td>
                          </tr>
                        )}

                    </tbody>

                  </table>

                </div>

              </div>

            </div>
          )}

          {/* ========================= */}
          {/* VULNERABILITIES */}
          {/* ========================= */}

          {activePage === 'Vulnerabilities' && (
            <div className="assets-section">

              <div className="assets-toolbar">

                <div className="assets-count">
                  <Bug size={19} />

                  <span>
                    {vulnerabilities.length} registered vulnerabilities
                  </span>
                </div>

                <div className="asset-search">
                  <Search size={17} />

                  <input
                    type="search"
                    placeholder="Search vulnerabilities..."
                    value={vulnerabilitySearch}
                    onChange={(e) =>
                      setVulnerabilitySearch(e.target.value)
                    }
                  />
                </div>

              </div>

              {/* ADD VULNERABILITY FORM */}

              {canCreateVulnerability &&
                showVulnerabilityForm && (
                  <div className="asset-form-panel">

                    <div className="form-heading">

                      <div>
                        <h2>Add New Vulnerability</h2>

                        <p className="muted">
                          Register a security vulnerability.
                        </p>
                      </div>

                      <button
                        className="close-btn"
                        type="button"
                        onClick={() =>
                          setShowVulnerabilityForm(false)
                        }
                      >
                        <X size={20} />
                      </button>

                    </div>

                    <form onSubmit={createVulnerability}>

                      <div className="asset-form-grid">

                        <div className="form-field full-width">
                          <label>Vulnerability title *</label>

                          <input
                            value={vulnerabilityForm.title}
                            onChange={(e) =>
                              setVulnerabilityForm({
                                ...vulnerabilityForm,
                                title: e.target.value
                              })
                            }
                            placeholder="Outdated OpenSSL Version"
                            required
                            maxLength={200}
                          />
                        </div>

                        <div className="form-field">
                          <label>Asset *</label>

                          <select
                            value={vulnerabilityForm.asset_id}
                            onChange={(e) =>
                              setVulnerabilityForm({
                                ...vulnerabilityForm,
                                asset_id: e.target.value
                              })
                            }
                            required
                          >
                            <option value="">
                              Select an asset
                            </option>

                            {assets.map((asset) => (
                              <option
                                key={asset.id}
                                value={asset.id}
                              >
                                {asset.name} (#{asset.id})
                              </option>
                            ))}
                          </select>
                        </div>

                        <div className="form-field">
                          <label>CVE ID</label>

                          <input
                            value={vulnerabilityForm.cve_id}
                            onChange={(e) =>
                              setVulnerabilityForm({
                                ...vulnerabilityForm,
                                cve_id: e.target.value
                              })
                            }
                            placeholder="CVE-2024-12345"
                          />
                        </div>

                        <div className="form-field">
                          <label>Severity *</label>

                          <select
                            value={vulnerabilityForm.severity}
                            onChange={(e) =>
                              setVulnerabilityForm({
                                ...vulnerabilityForm,
                                severity: e.target.value
                              })
                            }
                          >
                            {severityOptions.map((severity) => (
                              <option
                                key={severity}
                                value={severity}
                              >
                                {severity.toUpperCase()}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div className="form-field">
                          <label>Status *</label>

                          <select
                            value={vulnerabilityForm.status}
                            onChange={(e) =>
                              setVulnerabilityForm({
                                ...vulnerabilityForm,
                                status: e.target.value
                              })
                            }
                          >
                            {statusOptions.map((status) => (
                              <option
                                key={status}
                                value={status}
                              >
                                {status.replace('_', ' ').toUpperCase()}
                              </option>
                            ))}
                          </select>
                        </div>

                        <div className="form-field full-width">
                          <label>Description</label>

                          <textarea
                            value={vulnerabilityForm.description}
                            onChange={(e) =>
                              setVulnerabilityForm({
                                ...vulnerabilityForm,
                                description: e.target.value
                              })
                            }
                            placeholder="Describe the vulnerability..."
                            rows={3}
                          />
                        </div>

                      </div>

                      <div className="form-actions">

                        <button
                          type="button"
                          className="cancel-btn"
                          onClick={() =>
                            setShowVulnerabilityForm(false)
                          }
                        >
                          Cancel
                        </button>

                        <button
                          type="submit"
                          className="primary-btn form-submit"
                          disabled={
                            savingVulnerability ||
                            assets.length === 0
                          }
                        >
                          {savingVulnerability
                            ? 'Saving...'
                            : 'Save Vulnerability'}
                        </button>

                      </div>

                      {assets.length === 0 && (
                        <p className="muted">
                          Add an asset before registering a vulnerability.
                        </p>
                      )}

                    </form>

                  </div>
                )}

              {/* VULNERABILITIES TABLE */}

              <div className="assets-table-panel">

                <div className="table-responsive">

                  <table className="assets-table">

                    <thead>
                      <tr>
                        <th>Vulnerability</th>
                        <th>Asset</th>
                        <th>CVE ID</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>Action</th>
                      </tr>
                    </thead>

                    <tbody>

                      {filteredVulnerabilities.map((item) => (
                        <tr key={item.id}>

                          <td>
                            <div className="asset-name-cell">

                              <div className="asset-table-icon">
                                <Bug size={17} />
                              </div>

                              <div>
                                <strong>{item.title}</strong>

                                <small>
                                  Vulnerability #{item.id}
                                </small>
                              </div>

                            </div>
                          </td>

                          <td>
                            {getAssetName(item.asset_id)}
                          </td>

                          <td>{item.cve_id || '—'}</td>

                          <td>
                            {canUpdateVulnerability ? (
                              <select
                                className={`inline-select severity-${item.severity}`}
                                value={item.severity}
                                onChange={(e) =>
                                  updateVulnerability(item.id, {
                                    severity: e.target.value
                                  })
                                }
                              >
                                {severityOptions.map((severity) => (
                                  <option
                                    key={severity}
                                    value={severity}
                                  >
                                    {severity.toUpperCase()}
                                  </option>
                                ))}
                              </select>
                            ) : (
                              <span
                                className={`inline-select severity-${item.severity}`}
                              >
                                {item.severity?.toUpperCase()}
                              </span>
                            )}
                          </td>

                          <td>
                            {canUpdateVulnerability ? (
                              <select
                                className="inline-select"
                                value={item.status}
                                onChange={(e) =>
                                  updateVulnerability(item.id, {
                                    status: e.target.value
                                  })
                                }
                              >
                                {statusOptions.map((status) => (
                                  <option
                                    key={status}
                                    value={status}
                                  >
                                    {status.replace('_', ' ').toUpperCase()}
                                  </option>
                                ))}
                              </select>
                            ) : (
                              <span className="inline-select">
                                {item.status
                                  ?.replace('_', ' ')
                                  .toUpperCase()}
                              </span>
                            )}
                          </td>

                          <td>
                            <span className="muted">
                              #{item.id}
                            </span>
                          </td>

                        </tr>
                      ))}

                      {filteredVulnerabilities.length === 0 &&
                        !loading && (
                          <tr>
                            <td
                              colSpan="6"
                              className="empty-table"
                            >
                              No vulnerabilities found.
                            </td>
                          </tr>
                        )}

                    </tbody>

                  </table>

                </div>

              </div>

            </div>
          )}

          {/* ========================= */}
          {/* AUDIT LOGS - ADMIN ONLY */}
          {/* ========================= */}

          {activePage === 'Audit Logs' &&
            canViewAuditLogs && (
              <div className="assets-section">

                <div className="assets-toolbar">

                  <div className="assets-count">
                    <ClipboardList size={19} />

                    <span>
                      {auditLogs.length} recorded activities
                    </span>
                  </div>

                  <div className="asset-search">
                    <Search size={17} />

                    <input
                      type="search"
                      placeholder="Search audit logs..."
                      value={auditSearch}
                      onChange={(e) =>
                        setAuditSearch(e.target.value)
                      }
                    />
                  </div>

                </div>

                {/* AUDIT LOGS TABLE */}

                <div className="assets-table-panel">

                  <div className="panel-heading audit-panel-heading">
                    <h2>Activity History</h2>

                    <button
                      className="refresh-btn"
                      onClick={fetchAuditLogs}
                      disabled={loading}
                    >
                      <RefreshCw size={16} />
                      Refresh Logs
                    </button>
                  </div>

                  <div className="table-responsive">

                    <table className="assets-table">

                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>User</th>
                          <th>Action</th>
                          <th>Entity Type</th>
                          <th>Entity ID</th>
                          <th>Details</th>
                          <th>Date</th>
                        </tr>
                      </thead>

                      <tbody>

                        {filteredAuditLogs.map((log) => (
                          <tr key={log.id}>

                            <td>#{log.id}</td>

                            <td>
                              <span className="audit-user">
                                User #{log.user_id}
                              </span>
                            </td>

                            <td>
                              <span className="audit-action">
                                {log.action || '—'}
                              </span>
                            </td>

                            <td>{log.entity_type || '—'}</td>

                            <td>
                              {log.entity_id != null
                                ? `#${log.entity_id}`
                                : '—'}
                            </td>

                            <td className="audit-details">
                              {log.details || '—'}
                            </td>

                            <td>
                              {formatDate(log.created_at)}
                            </td>

                          </tr>
                        ))}

                        {filteredAuditLogs.length === 0 &&
                          !loading && (
                            <tr>
                              <td
                                colSpan="7"
                                className="empty-table"
                              >
                                No audit logs found.
                              </td>
                            </tr>
                          )}

                      </tbody>

                    </table>

                  </div>

                </div>

              </div>
            )}

        </section>

      </main>

    </div>
  )
}

export default App
