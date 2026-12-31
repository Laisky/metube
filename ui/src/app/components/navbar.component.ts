import { ChangeDetectionStrategy, ChangeDetectorRef, Component, DestroyRef, OnDestroy, OnInit, inject } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FontAwesomeModule } from '@fortawesome/angular-fontawesome';
import { NgbModule } from '@ng-bootstrap/ng-bootstrap';
import { faCheck, faClock, faDownload, faTachometerAlt, faTimesCircle } from '@fortawesome/free-solid-svg-icons';
import { merge } from 'rxjs';
import { CookieService } from 'ngx-cookie-service';
import { DownloadsService } from '../services/downloads.service';
import { SpeedPipe } from '../pipes';
import { Theme } from '../interfaces';
import { Themes } from '../theme';

/** The bar across the top: the counts of downloads by state, and the theme menu. */
@Component({
  selector: 'app-navbar',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [FontAwesomeModule, NgbModule, SpeedPipe],
  templateUrl: './navbar.component.html',
  styleUrl: './navbar.component.sass',
})
export class NavbarComponent implements OnInit, OnDestroy {
  private downloads = inject(DownloadsService);
  private cookieService = inject(CookieService);
  private cdr = inject(ChangeDetectorRef);
  private destroyRef = inject(DestroyRef);

  authenticatedTenants = false;
  scopedKeys = false;
  activeIdentityLabel = '';
  apiKeySession = false;
  activeKeyName = '';
  activeKeyFingerprint = '';
  signOutFailed = false;
  activeDownloads = 0;
  queuedDownloads = 0;
  completedDownloads = 0;
  failedDownloads = 0;
  totalSpeed = 0;

  themes: Theme[] = Themes;
  activeTheme: Theme | undefined;
  // The theme is the one setting kept in a cookie: the server sets it to
  // DEFAULT_THEME on a first visit. Everything else is in SettingsStore.
  private static readonly THEME_COOKIE_EXPIRY_DAYS = 3650;
  private colorSchemeMediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
  private onColorSchemeChanged = () => {
    if (this.activeTheme && this.activeTheme.id === 'auto') {
      this.setTheme(this.activeTheme);
    }
  };

  faCheck = faCheck;
  faClock = faClock;
  faDownload = faDownload;
  faTachometerAlt = faTachometerAlt;
  faTimesCircle = faTimesCircle;

  constructor() {
    this.activeTheme = this.getPreferredTheme();
    // Entries that were loaded before this component was created.
    this.updateMetrics();
    this.updateIdentity(this.downloads.configuration);
    this.downloads.configurationChanged.pipe(takeUntilDestroyed(this.destroyRef)).subscribe(config => {
      this.updateIdentity(config);
      this.cdr.markForCheck();
    });
    merge(this.downloads.queueChanged, this.downloads.doneChanged, this.downloads.updated)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe(() => {
        this.updateMetrics();
        this.cdr.markForCheck();
      });
  }

  private updateIdentity(config: Record<string, unknown>) {
    this.authenticatedTenants = config['AUTHENTICATED_TENANTS'] === true;
    this.scopedKeys = config['SCOPED_KEYS'] === true;
    this.activeIdentityLabel = '';
    this.apiKeySession = false;
    this.activeKeyName = '';
    this.activeKeyFingerprint = '';
    const identity = config['ACTIVE_IDENTITY'];
    if (!this.authenticatedTenants || !identity || typeof identity !== 'object') return;
    const data = identity as Record<string, unknown>;
    const name = typeof data['name'] === 'string' && data['name'].length <= 128 ? data['name'] : '';
    if (data['kind'] === 'account') {
      this.activeIdentityLabel = ['SSO', name].filter(Boolean).join(' · ');
    } else if (data['kind'] === 'api_key' && typeof data['fingerprint'] === 'string'
               && /^[a-f0-9]{12}$/.test(data['fingerprint'])) {
      this.apiKeySession = true;
      const fingerprint = data['fingerprint'];
      const label = 'fingerprint ' + fingerprint.slice(0, 8) + '…' + fingerprint.slice(8);
      this.activeKeyName = name;
      this.activeKeyFingerprint = label;
      this.activeIdentityLabel = ['API key', name, label].filter(Boolean).join(' · ');
    }
  }

  async signOut() {
    this.signOutFailed = false;
    try {
      // A form navigation under a no-referrer policy can carry Origin: null.
      // A same-origin fetch provides a verifiable origin and keeps the
      // server's CSRF guard strict. The root URL contains no credential.
      const response = await fetch('auth/logout', {
        method: 'POST', credentials: 'same-origin', referrerPolicy: 'strict-origin',
      });
      if (!response.ok) throw new Error('Sign-out failed');
      this.activeIdentityLabel = '';
      this.apiKeySession = false;
      this.activeKeyName = '';
      this.activeKeyFingerprint = '';
      this.cdr.markForCheck();
      window.location.assign('auth/sign-in');
    } catch {
      this.signOutFailed = true;
      this.cdr.markForCheck();
    }
  }

  ngOnInit() {
    this.setTheme(this.activeTheme!);
    this.colorSchemeMediaQuery.addEventListener('change', this.onColorSchemeChanged);
  }

  ngOnDestroy() {
    this.colorSchemeMediaQuery.removeEventListener('change', this.onColorSchemeChanged);
  }

  private getPreferredTheme() {
    let theme = 'auto';
    if (this.cookieService.check('metube_theme')) {
      theme = this.cookieService.get('metube_theme');
    }

    return this.themes.find(x => x.id === theme) ?? this.themes.find(x => x.id === 'auto');
  }

  themeChanged(theme: Theme) {
    this.cookieService.set('metube_theme', theme.id, { expires: NavbarComponent.THEME_COOKIE_EXPIRY_DAYS });
    this.setTheme(theme);
  }

  private setTheme(theme: Theme) {
    this.activeTheme = theme;
    if (theme.id === 'auto' && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      document.documentElement.setAttribute('data-bs-theme', 'dark');
    } else {
      document.documentElement.setAttribute('data-bs-theme', theme.id);
    }
  }

  private updateMetrics() {
    let active = 0;
    let queued = 0;
    let completed = 0;
    let failed = 0;
    let speed = 0;

    this.downloads.queue.forEach((download) => {
      if (download.status === 'downloading') {
        active++;
        speed += download.speed || 0;
      } else if (download.status === 'preparing' || download.status === 'postprocessing') {
        active++;
      } else if (download.status === 'queued' || download.status === 'pending' || download.status === 'scheduled') {
        queued++;
      }
    });

    this.downloads.done.forEach((download) => {
      if (download.status === 'finished') {
        completed++;
      } else if (download.status === 'error') {
        failed++;
      }
    });

    this.activeDownloads = active;
    this.queuedDownloads = queued;
    this.completedDownloads = completed;
    this.failedDownloads = failed;
    this.totalSpeed = speed;
  }
}
