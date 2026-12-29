export type Lang = 'ar' | 'en';

export type ViewId =
  | 'overview'
  | 'tunnel'
  | 'security'
  | 'routing'
  | 'keys'
  | 'verification';

export interface Copy {
  brand: string;
  offlineScope: string;
  runSuite: string;
  runningSuite: string;
  nav: Record<ViewId, string>;
  langSwitch: string;
  menuLabel: string;
  closeMenu: string;
}

export const COPY: Record<Lang, Copy> = {
  ar: {
    brand: 'CIPHER-CORE',
    offlineScope: 'نواة VPN مستقلة (Offline-First · سلالة AARAG)',
    runSuite: 'تشغيل الفحوصات',
    runningSuite: 'جارٍ التشغيل...',
    nav: {
      overview: 'نظرة عامة',
      tunnel: 'محرك الأنفاق (9 حالات)',
      security: 'الأمان و Kill Switch',
      routing: 'التوجيه و DNS',
      keys: 'المفاتيح و Ed25519',
      verification: 'الاختبارات والتوثيق',
    },
    langSwitch: 'EN',
    menuLabel: 'فتح القائمة',
    closeMenu: 'إغلاق القائمة',
  },
  en: {
    brand: 'CIPHER-CORE',
    offlineScope: 'Independent offline-first VPN core (AARAG lineage)',
    runSuite: 'Run Suite',
    runningSuite: 'Running...',
    nav: {
      overview: 'Overview',
      tunnel: 'Tunnel Engine (9-State)',
      security: 'Security & Kill Switch',
      routing: 'Routing & DNS',
      keys: 'Keys & Ed25519',
      verification: 'Verification & Docs',
    },
    langSwitch: 'AR',
    menuLabel: 'Open menu',
    closeMenu: 'Close menu',
  },
};
