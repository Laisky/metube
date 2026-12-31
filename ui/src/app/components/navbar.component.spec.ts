import { TestBed } from '@angular/core/testing';
import { CookieService } from 'ngx-cookie-service';
import { Subject } from 'rxjs';
import { NavbarComponent } from './navbar.component';
import { DownloadsService } from '../services/downloads.service';
import { Download } from '../interfaces';

describe('NavbarComponent', () => {
  let cookies: Map<string, string>;
  let downloads: {
    queue: Map<string, Download>;
    done: Map<string, Download>;
    queueChanged: Subject<void>;
    doneChanged: Subject<void>;
    updated: Subject<void>;
    configuration: Record<string, unknown>;
    configurationChanged: Subject<Record<string, unknown>>;
  };
  let prefersDark: boolean;
  const matchMediaBefore = Object.getOwnPropertyDescriptor(window, 'matchMedia');

  afterEach(() => {
    if (matchMediaBefore) {
      Object.defineProperty(window, 'matchMedia', matchMediaBefore);
    } else {
      delete (window as { matchMedia?: unknown }).matchMedia;
    }
  });

  beforeEach(async () => {
    cookies = new Map();
    prefersDark = false;
    downloads = {
      queue: new Map(),
      done: new Map(),
      queueChanged: new Subject<void>(),
      doneChanged: new Subject<void>(),
      updated: new Subject<void>(),
      configuration: {},
      configurationChanged: new Subject<Record<string, unknown>>(),
    };
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      configurable: true,
      value: () => ({ matches: prefersDark, addEventListener: vi.fn(), removeEventListener: vi.fn() }),
    });
    await TestBed.configureTestingModule({
      imports: [NavbarComponent],
      providers: [
        { provide: DownloadsService, useValue: downloads },
        {
          provide: CookieService,
          useValue: {
            check: (name: string) => cookies.has(name),
            get: (name: string) => cookies.get(name) ?? '',
            set: (name: string, value: string) => cookies.set(name, value),
          },
        },
      ],
    }).compileComponents();
  });

  function create() {
    const fixture = TestBed.createComponent(NavbarComponent);
    fixture.detectChanges();
    return fixture;
  }

  const metrics = (fixture: ReturnType<typeof create>) =>
    Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('.metric')).map((m) => m.textContent?.trim());

  const entry = (status: string, speed = 0) => ({ status, speed }) as unknown as Download;

  it('shows account controls only when tenant mode and scoped key login are advertised', () => {
    const fixture = create();
    const visible = () => (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(visible()).not.toContain('Sign out');
    downloads.configurationChanged.next({ AUTHENTICATED_TENANTS: true, SCOPED_KEYS: false });
    fixture.detectChanges();
    expect(visible()).toContain('Sign out');
    expect(visible()).not.toContain('Switch API key');
    downloads.configurationChanged.next({ AUTHENTICATED_TENANTS: true, SCOPED_KEYS: true });
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('a[href="auth/login?key_login=1"]')).not.toBeNull();
  });

  it('shows only the active key identity and clears it when the session switches or disconnects', () => {
    const fixture = create();
    const visible = () => (fixture.nativeElement as HTMLElement).textContent ?? '';
    downloads.configurationChanged.next({ AUTHENTICATED_TENANTS: true, SCOPED_KEYS: true,
      ACTIVE_IDENTITY: { kind: 'api_key', name: 'Work key', fingerprint: '12345678abcd' } });
    fixture.detectChanges();
    expect(visible()).toContain('API key · Work key · fingerprint 12345678…abcd');
    expect((fixture.nativeElement as HTMLElement).querySelector('.identity-fingerprint')?.textContent).toBe(' · fingerprint 12345678…abcd');
    expect(visible()).toContain('Switch to SSO');
    expect(visible()).not.toContain('Sign in again');
    downloads.configurationChanged.next({ AUTHENTICATED_TENANTS: true, SCOPED_KEYS: true,
      ACTIVE_IDENTITY: { kind: 'api_key', fingerprint: '87654321dcba' } });
    fixture.detectChanges();
    expect(visible()).not.toContain('Work key');
    expect(visible()).toContain('fingerprint 87654321…dcba');
    downloads.configurationChanged.next({ AUTHENTICATED_TENANTS: true, SCOPED_KEYS: true,
      ACTIVE_IDENTITY: { kind: 'account', name: 'Synthetic User' } });
    fixture.detectChanges();
    expect(visible()).toContain('SSO · Synthetic User');
    expect(visible()).not.toContain('Switch to SSO');
    expect(visible()).not.toContain('Sign in again');
    expect(visible()).not.toContain('fingerprint');
    downloads.configurationChanged.next({ AUTHENTICATED_TENANTS: true, SCOPED_KEYS: true,
      ACTIVE_IDENTITY: { kind: 'account' } });
    fixture.detectChanges();
    expect(visible()).toContain('SSO');
    expect(visible()).not.toContain('Synthetic User');
    downloads.configurationChanged.next({ AUTHENTICATED_TENANTS: true });
    fixture.detectChanges();
    expect(visible()).not.toContain('SSO');
    expect(visible()).not.toContain('Synthetic User');
    expect(visible()).not.toContain('fingerprint');
    expect((fixture.nativeElement as HTMLElement).querySelector('.identity-fingerprint')).toBeNull();
  });

  it('counts the downloads that were loaded before it was created', () => {
    downloads.queue.set('a', entry('downloading', 2048));
    downloads.queue.set('b', entry('postprocessing'));
    downloads.queue.set('c', entry('pending'));
    downloads.done.set('d', entry('finished'));
    downloads.done.set('e', entry('error'));

    expect(metrics(create())).toEqual(['2 downloading', '1 queued', '1 completed', '1 failed', '2 KB/s']);
  });

  it('shows a count only while there is something to count, and follows each kind of change', () => {
    const fixture = create();
    expect(metrics(fixture)).toEqual([]);

    downloads.queue.set('a', entry('queued'));
    downloads.queueChanged.next();
    fixture.detectChanges();
    expect(metrics(fixture)).toEqual(['1 queued']);

    downloads.queue.set('a', entry('downloading'));
    downloads.updated.next();
    fixture.detectChanges();
    expect(metrics(fixture)).toEqual(['1 downloading']);

    downloads.queue.delete('a');
    downloads.done.set('a', entry('finished'));
    downloads.doneChanged.next();
    fixture.detectChanges();
    expect(metrics(fixture)).toEqual(['1 completed']);
  });

  it('applies the theme the cookie names, and Auto follows the system setting', () => {
    cookies.set('metube_theme', 'light');
    create();
    expect(document.documentElement.getAttribute('data-bs-theme')).toBe('light');

    cookies.set('metube_theme', 'auto');
    prefersDark = true;
    create();
    expect(document.documentElement.getAttribute('data-bs-theme')).toBe('dark');

    cookies.delete('metube_theme');
    prefersDark = false;
    const fixture = create();
    expect(fixture.componentInstance.activeTheme?.id).toBe('auto');
    expect(document.documentElement.getAttribute('data-bs-theme')).toBe('auto');
  });

  it('remembers a chosen theme in the cookie the server reads', () => {
    const navbar = create().componentInstance;

    navbar.themeChanged(navbar.themes.find((t) => t.id === 'dark')!);

    expect(cookies.get('metube_theme')).toBe('dark');
    expect(document.documentElement.getAttribute('data-bs-theme')).toBe('dark');
    expect(navbar.activeTheme?.id).toBe('dark');
  });
});
