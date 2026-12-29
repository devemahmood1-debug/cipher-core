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
  verifiedOffline: string;
  pendingDevice: string;
  notStarted: string;
}

export const COPY: Record<Lang, Copy> = {
  ar: {
    brand: 'AARAG VPN CORE',
    offlineScope: 'نواة مستقلة معزولة محلياً دون اتصال خارجي',
    runSuite: 'تشغيل الفحوصات',
    runningSuite: 'جارٍ التشغيل...',
    nav: {
      overview: 'نظرة عامة',
      tunnel: 'محرك الأنفاق',
      security: 'الأمان و Kill Switch',
      routing: 'التوجيه و DNS',
      keys: 'المفاتيح والبروتوكول',
      verification: 'الاختبارات والتوثيق',
    },
    langSwitch: 'EN',
    menuLabel: 'فتح القائمة',
    closeMenu: 'إغلاق القائمة',
    verifiedOffline: 'تم التحقق محلياً',
    pendingDevice: 'بانتظار بيئة Android',
    notStarted: 'لم يبدأ بعد',
  },
  en: {
    brand: 'AARAG VPN CORE',
    offlineScope: 'Independent offline-first VPN core architecture',
    runSuite: 'Run Suite',
    runningSuite: 'Running...',
    nav: {
      overview: 'Overview',
      tunnel: 'Tunnel Engine',
      security: 'Security & Kill Switch',
      routing: 'Routing & DNS',
      keys: 'Keys & Protocol',
      verification: 'Verification & Docs',
    },
    langSwitch: 'AR',
    menuLabel: 'Open menu',
    closeMenu: 'Close menu',
    verifiedOffline: 'Verified Offline',
    pendingDevice: 'Pending Android',
    notStarted: 'Not Started',
  },
};
