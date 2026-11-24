import { type ReactNode } from 'react'
import { useLocation, Link } from 'react-router-dom'
import {
  Shield, LayoutDashboard, Activity, Bell, BookOpen,
  Users, Settings, Search, LogOut, Monitor, FileText, ChevronRight, HeartPulse, Boxes, Fingerprint, Rocket, Gauge,
} from 'lucide-react'
import { useAuth } from '../hooks/useAuth'

const navGroups: { title: string; items: { path: string; label: string; icon: typeof Shield; screen: string }[] }[] = [
  {
    title: 'İzleme',
    items: [
      { path: '/',        label: 'Panel',    icon: LayoutDashboard, screen: 'dashboard' },
      { path: '/events',  label: 'Olaylar',  icon: Activity,        screen: 'events' },
      { path: '/alerts',  label: 'Alarmlar', icon: Bell,            screen: 'alerts' },
      { path: '/search',  label: 'Arama',    icon: Search,          screen: 'search' },
    ],
  },
  {
    title: 'Yönetim',
    items: [
      { path: '/agents',       label: 'Ajanlar',        icon: Monitor,     screen: 'agents' },
      { path: '/groups',       label: 'Gruplar',        icon: Boxes,       screen: 'groups' },
      { path: '/policies',     label: 'Politikalar',    icon: BookOpen,    screen: 'policies' },
      { path: '/fingerprints', label: 'Parmak İzleri',  icon: Fingerprint, screen: 'fingerprints' },
      { path: '/rollouts',     label: 'Güncellemeler',  icon: Rocket,      screen: 'rollouts' },
      { path: '/reports',      label: 'Raporlar',       icon: FileText,    screen: 'reports' },
    ],
  },
  {
    title: 'Sistem',
    items: [
      { path: '/users',    label: 'Kullanıcılar',   icon: Users,      screen: 'users' },
      { path: '/system',   label: 'Sistem Sağlığı', icon: HeartPulse, screen: 'system' },
      { path: '/performance', label: 'Performans',  icon: Gauge,      screen: 'performance' },
      { path: '/settings', label: 'Ayarlar',        icon: Settings,   screen: 'settings' },
    ],
  },
]

export default function Layout({ children }: { children: ReactNode }) {
  const { pathname } = useLocation()
  const { role, logout, hasScreen } = useAuth()

  return (
    <div className="flex h-screen overflow-hidden" style={{ background: 'var(--s0)' }}>
      {}
      <aside className="w-60 flex flex-col shrink-0" style={{ background: 'var(--s1)', borderRight: '1px solid var(--line)' }}>
        {}
        <div className="flex items-center gap-2.5 px-4 h-16 shrink-0" style={{ borderBottom: '1px solid var(--line)' }}>
          <div className="w-9 h-9 rounded-xl flex items-center justify-center shadow-glow"
               style={{ background: 'linear-gradient(135deg, #2563eb, #1d4ed8)' }}>
            <Shield className="w-5 h-5 text-white" />
          </div>
          <div className="leading-tight">
            <div className="font-display font-bold text-white text-[15px] tracking-tight">LinuxDLP</div>
            <div className="text-[10px] text-gray-500 uppercase tracking-[0.18em]">Data Loss Prevention</div>
          </div>
        </div>

        {}
        <nav className="flex-1 px-2.5 py-3 space-y-5 overflow-y-auto">
          {navGroups.map((group) => {
            const items = group.items.filter((n) => hasScreen(n.screen))
            if (items.length === 0) return null
            return (
              <div key={group.title}>
                <p className="px-3 mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-gray-600">{group.title}</p>
                <div className="space-y-0.5">
                  {items.map((item) => {
                    const active = pathname === item.path || (item.path !== '/' && pathname.startsWith(item.path))
                    return (
                      <Link key={item.path} to={item.path}>
                        <div className={`sidebar-item ${active ? 'active' : ''}`}>
                          <item.icon className="w-[18px] h-[18px] shrink-0" />
                          <span className="flex-1">{item.label}</span>
                          {active && <ChevronRight className="w-3 h-3 opacity-60" />}
                        </div>
                      </Link>
                    )
                  })}
                </div>
              </div>
            )
          })}
        </nav>

        {}
        <div className="p-2.5" style={{ borderTop: '1px solid var(--line)' }}>
          <div className="flex items-center gap-2.5 px-2.5 py-2 rounded-lg" style={{ background: 'var(--s2)' }}>
            <div className="w-8 h-8 rounded-lg flex items-center justify-center text-xs font-bold text-white uppercase shrink-0"
                 style={{ background: 'linear-gradient(135deg, #3b82f6, #1d4ed8)' }}>
              {(localStorage.getItem('dlp_user') ?? role ?? 'U')[0]}
            </div>
            <Link to="/profile" className="flex-1 min-w-0" title="Profil ve güvenlik">
              <div className="text-xs font-semibold text-gray-200 truncate">
                {localStorage.getItem('dlp_user') ?? 'Kullanıcı'}
              </div>
              <div className="text-[11px] text-gray-500 capitalize">{role}</div>
            </Link>
            <button onClick={logout} className="btn-icon hover:!text-red-400" title="Çıkış">
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </aside>

      {}
      <main className="flex-1 overflow-auto">
        {children}
      </main>
    </div>
  )
}
