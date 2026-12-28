import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react'

export type Language = 'id' | 'en'

const STORAGE_KEY = 'heemalscan.language'

interface LanguageValue {
  lang: Language
  setLang: (lang: Language) => void
}

const LanguageContext = createContext<LanguageValue>({
  lang: 'id',
  setLang: () => {},
})

function storedLanguage(): Language {
  try {
    const query = new URLSearchParams(window.location.search).get('lang')
    if (query === 'id' || query === 'en') return query
  } catch {
    // Ignore malformed URLs and fall back to stored preference.
  }
  try {
    const value = window.localStorage.getItem(STORAGE_KEY)
    if (value === 'id' || value === 'en') return value
  } catch {
    // Storage may be unavailable in privacy-restricted contexts.
  }
  return 'id'
}

export function LanguageProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Language>(storedLanguage)
  const setLang = (next: Language) => {
    setLangState(next)
    try {
      window.localStorage.setItem(STORAGE_KEY, next)
    } catch {
      // Keep the in-memory choice when storage is unavailable.
    }
  }
  useEffect(() => {
    document.documentElement.lang = lang
  }, [lang])
  return (
    <LanguageContext.Provider value={{ lang, setLang }}>
      {children}
    </LanguageContext.Provider>
  )
}

export function useLanguage() {
  return useContext(LanguageContext)
}

export function useText() {
  const { lang } = useLanguage()
  return {
    lang,
    tr: (id: string, en: string) => (lang === 'en' ? en : id),
  }
}
