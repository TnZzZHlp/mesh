import { ref } from 'vue'

export type PageId = 'overview' | 'members' | 'topology' | 'routes' | 'upgrades' | 'settings'

const ROUTES: Record<PageId, string> = {
  overview: '/',
  members: '/members',
  topology: '/topology',
  routes: '/routes',
  upgrades: '/upgrades',
  settings: '/settings',
}

function resolvePage(pathname: string): PageId {
  const clean = pathname.replace(/\/+$/, '') || '/'
  for (const [id, path] of Object.entries(ROUTES) as [PageId, string][]) {
    if (path === clean) return id
  }
  return 'overview'
}

const currentPage = ref<PageId>(resolvePage(window.location.pathname))

window.addEventListener('popstate', () => {
  currentPage.value = resolvePage(window.location.pathname)
})

export function useRouter() {
  function navigate(page: PageId) {
    if (currentPage.value === page) return
    currentPage.value = page
    const target = ROUTES[page]
    if (window.location.pathname !== target) {
      window.history.pushState(null, '', target)
    }
  }

  return {
    page: currentPage,
    navigate,
    href: (page: PageId) => ROUTES[page],
  }
}
