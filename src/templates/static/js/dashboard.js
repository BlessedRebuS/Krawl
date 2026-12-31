// Alpine.js Dashboard Application
document.addEventListener('alpine:init', () => {

    // Register HTMX-loaded panel components here (not in partials)
    // so they are available before Alpine processes the DOM.
    Alpine.data('banManagement', () => ({
        newBanIp: '',
        banLoading: false,
        banMessage: '',
        banSuccess: false,

        init() {},

        async forceBan() {
            if (!this.newBanIp) return;
            this.banLoading = true;
            this.banMessage = '';
            try {
                const resp = await fetch(`${window.__DASHBOARD_PATH__}/api/ban-override`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'same-origin',
                    body: JSON.stringify({ ip: this.newBanIp, action: 'ban' }),
                });
                const data = await resp.json();
                if (resp.ok) {
                    this.banSuccess = true;
                    this.banMessage = `IP ${this.newBanIp} added to banlist`;
                    this.newBanIp = '';
                    this.refreshOverrides();
                } else {
                    this.banSuccess = false;
                    this.banMessage = data.error || 'Failed to ban IP';
                }
            } catch {
                this.banSuccess = false;
                this.banMessage = 'Request failed';
            }
            this.banLoading = false;
        },

        refreshOverrides() {
            const container = document.getElementById('overrides-container');
            if (container && typeof htmx !== 'undefined') {
                htmx.ajax('GET', `${window.__DASHBOARD_PATH__}/htmx/ban/overrides?page=1`, {
                    source: '#overrides-container', target: '#overrides-container',
                    swap: 'innerHTML'
                });
            }
        },
    }));

    Alpine.data('trackManagement', () => ({
        newTrackIp: '',
        trackLoading: false,
        trackMessage: '',
        trackSuccess: false,

        init() {},

        async trackIp() {
            if (!this.newTrackIp) return;
            this.trackLoading = true;
            this.trackMessage = '';
            try {
                const resp = await fetch(`${window.__DASHBOARD_PATH__}/api/track-ip`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'same-origin',
                    body: JSON.stringify({ ip: this.newTrackIp, action: 'track' }),
                });
                const data = await resp.json();
                if (resp.ok) {
                    this.trackSuccess = true;
                    this.trackMessage = `IP ${this.newTrackIp} is now being tracked`;
                    this.newTrackIp = '';
                    this.refreshList();
                } else {
                    this.trackSuccess = false;
                    this.trackMessage = data.error || 'Failed to track IP';
                }
            } catch {
                this.trackSuccess = false;
                this.trackMessage = 'Request failed';
            }
            this.trackLoading = false;
        },

        refreshList() {
            const container = document.getElementById('tracked-ips-container');
            if (container && typeof htmx !== 'undefined') {
                htmx.ajax('GET', `${window.__DASHBOARD_PATH__}/htmx/tracked-ips/list?page=1`, {
                    source: '#tracked-ips-container', target: '#tracked-ips-container',
                    swap: 'innerHTML'
                });
            }
        },
    }));

    Alpine.data('settingsPanel', () => ({
        tab: 'maintenance',
        tasks: [],
        // Which pod is serving this page, so a task's last-run pod can be shown
        // as "this one" rather than just another hostname.
        thisPod: '',
        selected: {},
        loading: true,
        busy: null,
        status: '',
        statusOk: false,

        // Configuration tab. Fetched on first open rather than with the
        // modal, so opening Maintenance stays one request.
        configSections: [],
        configLoading: false,
        configLoaded: false,
        configError: '',
        configFilter: '',

        async load() {
            const dp = window.__DASHBOARD_PATH__ || '';
            this.loading = true;
            try {
                const resp = await fetch(`${dp}/api/tasks`, { credentials: 'same-origin' });
                if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
                const data = await resp.json();
                this.tasks = data.tasks || [];
                this.thisPod = data.this_pod || '';
                // Seed a selection array for every task exposing options, so
                // x-model has something to bind to.
                for (const t of this.tasks) {
                    if (t.options && !this.selected[t.name]) this.selected[t.name] = [];
                }
            } catch (e) {
                this.status = `Could not load tasks: ${e.message}`;
                this.statusOk = false;
            } finally {
                this.loading = false;
            }
        },

        async runTask(task) {
            const dp = window.__DASHBOARD_PATH__ || '';
            const targets = task.options ? (this.selected[task.name] || []) : null;
            if (task.options && targets.length === 0) {
                this.status = 'Select at least one option before running.';
                this.statusOk = false;
                return;
            }
            this.busy = task.name;
            this.status = '';
            try {
                const resp = await fetch(`${dp}/api/tasks/run`, {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name: task.name, targets }),
                });
                const data = await resp.json();
                if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
                const detail = data.result
                    ? ` — ${Object.entries(data.result).map(([k, v]) => `${k}: ${v}`).join(', ')}`
                    : '';
                this.status = `${task.name} finished in ${data.elapsed_seconds}s${detail}`;
                this.statusOk = true;
            } catch (e) {
                this.status = `${task.name} failed: ${e.message}`;
                this.statusOk = false;
            } finally {
                this.busy = null;
                await this.load();
            }
        },

        showConfig() {
            this.tab = 'config';
            if (!this.configLoaded) this.loadConfig();
        },

        async loadConfig() {
            const dp = window.__DASHBOARD_PATH__ || '';
            this.configLoading = true;
            this.configError = '';
            try {
                const resp = await fetch(`${dp}/api/config`, { credentials: 'same-origin' });
                if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
                const data = await resp.json();
                this.configSections = data.sections || [];
                this.configLoaded = true;
            } catch (e) {
                this.configError = `Could not load configuration: ${e.message}`;
            } finally {
                this.configLoading = false;
            }
        },

        // Match on the full key, not the shortened label, so typing "postgres"
        // finds the whole block even though the rows there read "host", "port".
        visibleFields(section) {
            const q = this.configFilter.trim().toLowerCase();
            if (!q) return section.fields;
            return section.fields.filter((f) =>
                f.key.toLowerCase().includes(q) ||
                section.name.toLowerCase().includes(q) ||
                (!f.sensitive && this.formatValue(f.value).toLowerCase().includes(q))
            );
        },

        anyVisible() {
            return this.configSections.some((s) => this.visibleFields(s).length > 0);
        },

        isEmpty(value) {
            return value === null || value === undefined || value === '' ||
                (Array.isArray(value) && value.length === 0);
        },

        formatValue(value) {
            if (this.isEmpty(value)) return 'not set';
            if (Array.isArray(value)) return value.join(', ');
            if (typeof value === 'boolean') return value ? 'true' : 'false';
            return String(value);
        },
    }));

    Alpine.data('webhookManagement', () => ({
        accountId: '',
        authToken: '',
        listName: 'krawl_banlist',
        syncInterval: 30,
        zoneId: '',
        zoneName: '',
        ruleAction: 'block',
        cfEnabled: false,
        listId: null,
        selectedCategories: ['attacker'],
        lastSync: null,
        lastSyncStatus: null,
        lastSyncError: null,
        saving: false,
        syncing: false,
        testResult: '',
        testOk: false,
        syncStatus: '',
        syncOk: false,
        wafRuleStatus: '',
        wafRuleOk: false,
        allCategories: [
            { value: 'attacker', label: 'Attackers' },
            { value: 'bad_crawler', label: 'Bad Crawlers' },
            { value: 'regular_user', label: 'Regular Users' },
            { value: 'good_crawler', label: 'Good Crawlers' },
            { value: 'timed_out', label: 'Timed Out' },
        ],

        async init() {
            const dp = window.__DASHBOARD_PATH__ || '';
            try {
                const resp = await fetch(`${dp}/api/webhooks/status`, { credentials: 'same-origin' });
                if (resp.ok) {
                    const data = await resp.json();
                    const cf = data.cloudflare || {};
                    this.accountId = cf.account_id || '';
                    this.authToken = cf.auth_token || '';
                    this.listName = cf.list_name || 'krawl_banlist';
                    this.syncInterval = cf.sync_interval_minutes || 30;
                    this.zoneId = cf.zone_id || '';
                    this.zoneName = cf.zone_name || '';
                    this.ruleAction = cf.rule_action || 'block';
                    this.cfEnabled = cf.enabled || false;
                    this.wafRuleStatus = (cf.zone_id && cf.waf_rule_created) ? 'WAF rule active' : '';
                    this.wafRuleOk = !!(cf.zone_id && cf.waf_rule_created);
                    this.listId = cf.list_id || null;
                    this.selectedCategories = cf.categories || ['attacker'];
                    this.lastSync = cf.last_sync ? new Date(cf.last_sync).toLocaleString() : null;
                    this.lastSyncStatus = cf.last_sync_status || null;
                    this.lastSyncError = cf.last_sync_error || null;
                }
            } catch {}
        },

        async saveConfig() {
            if (!this.accountId || !this.authToken) {
                this.testResult = 'Account ID and API Token are required';
                this.testOk = false;
                return;
            }
            this.saving = true;
            this.testResult = '';
            this.syncStatus = '';
            const dp = window.__DASHBOARD_PATH__ || '';
            try {
                const resp = await fetch(`${dp}/api/webhooks/cloudflare/save`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'same-origin',
                    body: JSON.stringify({
                        account_id: this.accountId,
                        auth_token: this.authToken,
                        list_name: this.listName,
                        sync_interval_minutes: this.syncInterval,
                        categories: this.selectedCategories,
                        enabled: this.cfEnabled,
                        zone_id: this.zoneId,
                        rule_action: this.ruleAction,
                    }),
                });
                const data = await resp.json();
                if (resp.ok) {
                    this.listId = data.list_id;
                    if (data.zone_name) this.zoneName = data.zone_name;
                    this.wafRuleStatus = '';
                    this.wafRuleOk = false;
                    if (data.rule_created) { this.wafRuleStatus = 'WAF rule created'; this.wafRuleOk = true; }
                    else if (data.rule_exists) { this.wafRuleStatus = 'WAF rule active'; this.wafRuleOk = true; }
                    this.testResult = data.warning || ('Saved (' + (data.list_name || this.listName) + ')');
                    this.testOk = !data.warning;
                } else {
                    this.testResult = data.error || 'Save failed';
                    this.testOk = false;
                }
            } catch {
                this.testResult = 'Request failed';
                this.testOk = false;
            }
            this.saving = false;
        },

        async syncNow() {
            this.syncing = true;
            this.syncStatus = '';
            const dp = window.__DASHBOARD_PATH__ || '';
            try {
                const resp = await fetch(`${dp}/api/webhooks/cloudflare/sync`, {
                    method: 'POST',
                    credentials: 'same-origin',
                });
                const data = await resp.json();
                if (resp.ok) {
                    this.syncStatus = 'Synced ' + data.count + ' IPs to CloudFlare';
                    this.syncOk = true;
                    this.lastSync = new Date().toLocaleString();
                    this.lastSyncStatus = 'ok';
                    this.lastSyncError = null;
                } else {
                    this.syncStatus = data.error || 'Sync failed';
                    this.syncOk = false;
                    this.lastSyncStatus = 'error';
                    this.lastSyncError = data.error;
                }
            } catch {
                this.syncStatus = 'Request failed';
                this.syncOk = false;
            }
            this.syncing = false;
        },

        async deleteConfig() {
            const dp = window.__DASHBOARD_PATH__ || '';
            try {
                const resp = await fetch(`${dp}/api/webhooks/cloudflare/config`, {
                    method: 'DELETE',
                    credentials: 'same-origin',
                });
                const data = await resp.json();
                if (resp.ok) {
                    this.accountId = '';
                    this.authToken = '';
                    this.zoneId = '';
                    this.zoneName = '';
                    this.ruleAction = 'block';
                    this.wafRuleStatus = '';
                    this.wafRuleOk = false;
                    this.listId = null;
                    this.lastSync = null;
                    this.lastSyncStatus = null;
                    this.lastSyncError = null;
                    this.testResult = 'Config deleted';
                    this.testOk = true;
                } else {
                    this.testResult = data.error || 'Delete failed';
                    this.testOk = false;
                }
            } catch {
                this.testResult = 'Request failed';
                this.testOk = false;
            }
        },
    }));

    Alpine.data('dashboardApp', () => ({
        // State
        tab: 'overview',
        dashboardPath: window.__DASHBOARD_PATH__ || '',

        // Export IPs modal
        exportModal: { show: false, categories: ['attacker'], fwtype: 'raw', error: '', loading: false, mergeBanlists: false, maxLastSeenAge: '30d', excludeCdn: ['cloudflare', 'fastly', 'cloudfront', 'google', 'bunny'] },
        settingsModal: { show: false },
        banlistSources: [],
        showBanlistSources: false,

        // Raw request modal
        rawModal: { show: false, content: '', highlightedContent: '', logId: null, attachments: [], attachmentsShow: false, hasAttachments: false, detections: [], hoverDetection: null, pinnedDetection: null },

        // Captured file viewer modal
        fileModal: { show: false, content: '', filename: '', contentType: '', size: '', logId: null, index: null, binary: false },

        // Map state
        mapInitialized: false,

        // Chart state
        chartLoaded: false,

        // IP Insight state
        insightIp: null,

        // Auth state (UI only — actual security enforced server-side via cookie)
        authenticated: false,
        authModal: { show: false, password: '', error: '', loading: false },
        scriptModal: { show: false, path: '', customJs: '', allowScripts: false, error: '', loading: false },
        uploadModal: { show: false, path: '', fileName: '', fileContent: '', error: '', success: '', loading: false, dragging: false },

        // Expand overlay state
        expandOverlay: { show: false, title: '', endpoint: '', pageSize: 25, search: '', categories: [], honeypotOnly: false, method: '', attackType: '', excludes: [], invert: false, attackTypes: [], ipFilter: '', artifactKind: '', artifactValue: '', shared: false },

        // ⌘K search palette, opened from the header button.
        palette: { open: false },
        isMac: /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent),

        // One entry point for every nav control, so protected tabs stay
        // behind auth whichever way they were reached.
        go(tab) {
            const routes = {
                'overview': () => this.switchToOverview(),
                'attacks': () => this.switchToAttacks(),
                'threats': () => this.switchToThreats(),
                'advanced-search': () => this.switchToAdvancedSearch(),
                'ip-insight': () => this.switchToIpInsight(),
                'tracked-ips': () => this.switchToTrackedIps(),
                'banlist': () => this.switchToBanlist(),
                'timedout': () => this.switchToTimedOut(),
                'deception': () => this.switchToDeception(),
                'rules': () => this.switchToRules(),
                'webhooks': () => this.switchToWebhooks(),
            };
            (routes[tab] || routes.overview)();
            window.scrollTo({ top: 0 });
            this._revealActiveTab();
        },

        // On a phone the tab strip scrolls sideways. Keep the active tab in
        // view, and fade whichever edge still hides tabs so the strip reads
        // as scrollable rather than cut off.
        _revealActiveTab() {
            this.$nextTick(() => {
                const active = document.querySelector('.tabbar .nav-item.active');
                if (active) active.scrollIntoView({ inline: 'nearest', block: 'nearest' });
            });
        },
        _bindTabbarEdges() {
            const bar = document.querySelector('.tabbar');
            if (!bar) return;
            const edges = () => {
                bar.classList.toggle('more-left', bar.scrollLeft > 4);
                bar.classList.toggle('more-right', bar.scrollLeft + bar.clientWidth < bar.scrollWidth - 4);
            };
            bar.addEventListener('scroll', edges, { passive: true });
            window.addEventListener('resize', edges);
            this.$watch('authenticated', () => this.$nextTick(edges));
            edges();
        },

        // ⌘K / Ctrl K or / opens search; "g" then a letter jumps to a tab.
        // Ignored while typing, and while a modal other than the palette is up.
        _bindShortcuts() {
            let pendingG = 0;
            const jumps = { o: 'overview', a: 'attacks', t: 'threats', s: 'advanced-search', i: 'ip-insight' };
            document.addEventListener('keydown', (e) => {
                if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
                    e.preventDefault();
                    this.palette.open ? this.closePalette() : this.openPalette();
                    return;
                }
                const el = e.target;
                const typing = el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName));
                if (typing || e.metaKey || e.ctrlKey || e.altKey || this._popupStack.length) return;
                if (e.key === '/') {
                    e.preventDefault();
                    this.openPalette();
                } else if (e.key === 'g') {
                    pendingG = Date.now();
                } else if (pendingG && Date.now() - pendingG < 1200 && jumps[e.key]) {
                    pendingG = 0;
                    this.go(jumps[e.key]);
                } else {
                    pendingG = 0;
                }
            });
        },

        openPalette() {
            this.palette.open = true;
            // Results collapsed when a result was opened; show them again.
            const results = document.querySelector('#search-results-container .search-results');
            if (results) results.classList.remove('search-collapsed');
            this.$nextTick(() => {
                const input = document.getElementById('search-input');
                if (input) { input.focus(); input.select(); }
            });
        },

        closePalette() {
            this.palette.open = false;
        },

        // LIFO of active popups (raw/file modal can open over the expand
        // overlay); ESC closes only the most recently opened one.
        _popupStack: [],

        // Flag to prevent double-triggering during init
        _initializingHash: false,

        _trackPopup(show, key) {
            const idx = this._popupStack.indexOf(key);
            if (show && idx === -1) this._popupStack.push(key);
            else if (!show && idx !== -1) this._popupStack.splice(idx, 1);
        },

        async init() {
            // Check if already authenticated (cookie-based)
            try {
                const resp = await fetch(`${this.dashboardPath}/api/auth/check`, { credentials: 'same-origin' });
                const data = await resp.json();
                this.authenticated = resp.ok && data.authenticated === true;
            } catch {}

            // Sync ban action button visibility with auth state
            this.$watch('authenticated', (val) => updateBanActionVisibility(val));
            updateBanActionVisibility(this.authenticated);

            // Track popup z-order so Escape closes only the topmost one.
            this.$watch('expandOverlay.show', (show) => {
                document.body.style.overflow = show ? 'hidden' : '';
                this._trackPopup(show, 'overlay');
            });
            this.$watch('rawModal.show', (show) => this._trackPopup(show, 'raw'));
            this.$watch('fileModal.show', (show) => this._trackPopup(show, 'file'));
            this.$watch('authModal.show', (show) => this._trackPopup(show, 'auth'));
            this.$watch('exportModal.show', (show) => this._trackPopup(show, 'export'));
            this.$watch('palette.open', (open) => this._trackPopup(open, 'palette'));
            // Anything opened from a search result (attack overlay, insight)
            // replaces the palette rather than stacking under it.
            this.$watch('expandOverlay.show', (show) => { if (show) this.palette.open = false; });
            // Closing the Attacks overlay lets the tab catch up with its edits.
            this.$watch('expandOverlay.show', (show) => { if (!show && this.expandOverlay.shared) _attacksRefresh(false); });
            this.$watch('tab', () => { this.palette.open = false; });
            this._bindShortcuts();
            this._bindTabbarEdges();
            document.addEventListener('keydown', (e) => {
                if (e.key !== 'Escape') return;
                if (!this._popupStack.length) return;
                const top = this._popupStack[this._popupStack.length - 1];
                if (top === 'palette') this.closePalette();
                else if (top === 'overlay') this.expandOverlay.show = false;
                else if (top === 'raw') this.closeRawModal();
                else if (top === 'file') this.closeFileModal();
                else if (top === 'auth') this.authModal.show = false;
                else if (top === 'export') this.exportModal.show = false;
            });

            // Fetch banlist sources when export modal opens
            this.$watch('exportModal.show', async (show) => {
                if (show) {
                    try {
                        const resp = await fetch(`${this.dashboardPath}/api/banlist-sources`, { credentials: 'same-origin' });
                        if (resp.ok) {
                            const data = await resp.json();
                            this.banlistSources = data.sources || [];
                        }
                    } catch {}
                }
            });

            // Set flag to prevent double-triggering during initialization
            this._initializingHash = true;

            // Handle hash-based tab routing on page load
            const hash = window.location.hash.slice(1);
            if (hash === 'ip-stats' || /^attacks(\?|$)/.test(hash)) {
                this.switchToAttacks();
            } else if (hash === 'banlist' && this.authenticated) {
                this.switchToBanlist();
            } else if (hash === 'timedout' && this.authenticated) {
                this.switchToTimedOut();
            } else if (hash === 'tracked-ips' && this.authenticated) {
                this.switchToTrackedIps();
            } else if (hash === 'deception' && this.authenticated) {
                this.switchToDeception();
            } else if (hash === 'rules' && this.authenticated) {
                this.switchToRules();
            } else if (hash === 'webhooks' && this.authenticated) {
                this.switchToWebhooks();
            } else if (hash === 'threats') {
                this.switchToThreats();
            } else if (hash === 'advanced-search') {
                this.switchToAdvancedSearch();
            } else if (hash.startsWith('ip-insight/') && hash.length > 11) {
                this.openIpInsight(decodeURIComponent(hash.slice(11)));
            } else if (hash === 'overview' || !hash) {
                this.switchToOverview();
            } else {
                // Default to overview if hash is unrecognized
                this.switchToOverview();
            }

            // Wait for this tick to complete, then allow hashchange events
            this.$nextTick(() => {
                this._initializingHash = false;
                
                // Listen for hash changes (after initialization)
                window.addEventListener('hashchange', () => {
                    const h = window.location.hash.slice(1);
                    if (h === 'ip-stats' || /^attacks(\?|$)/.test(h)) {
                        // On the tab already: a pasted link or Back replaces the drill-down.
                        if (this.tab === 'attacks') applyAttacksHash(window.location.hash);
                        else this.switchToAttacks();
                    } else if (h === 'banlist') {
                        if (this.authenticated) this.switchToBanlist();
                    } else if (h === 'timedout') {
                        if (this.authenticated) this.switchToTimedOut();
                    } else if (h === 'tracked-ips') {
                        if (this.authenticated) this.switchToTrackedIps();
                    } else if (h === 'deception') {
                        if (this.authenticated) this.switchToDeception();
                    } else if (h === 'rules') {
                        if (this.authenticated) this.switchToRules();
                    } else if (h === 'webhooks') {
                        if (this.authenticated) this.switchToWebhooks();
                    } else if (h === 'threats') {
                        if (this.tab !== 'threats') this.switchToThreats();
                    } else if (h === 'advanced-search') {
                        if (this.tab !== 'advanced-search') this.switchToAdvancedSearch();
                    } else if (h.startsWith('ip-insight/')) {
                        const ip = decodeURIComponent(h.slice(11));
                        if (ip && (ip !== this.insightIp || this.tab !== 'ip-insight')) this.openIpInsight(ip);
                    } else if (h !== 'ip-insight') {
                        // Overview, an empty hash (Back to the first page) or
                        // anything unknown. IP Insight now owns its own hash,
                        // so leaving it this way must switch tabs too.
                        this.switchToOverview();
                    }
                });
            });
        },

        switchToAttacks() {
            if (this.tab === 'attacks') return;  // Prevent duplicate loading
            // A link or reload carries the drill-down; otherwise keep the last one.
            if (/^#attacks\?/.test(window.location.hash)) applyAttacksHash(window.location.hash, false);
            else attacksRestoreFilters();
            this.tab = 'attacks';
            writeAttacksHash();

            // x-if inserts new DOM — HTMX must process it for hx-trigger to work
            this.$nextTick(() => {
                setTimeout(() => {
                    renderAttacksBar();
                    attacksLoadTypes();
                    if (typeof loadAttackTrendsChart === 'function') {
                        loadAttackTrendsChart();
                    }
                    // Process all HTMX containers in the attacks tab
                    document.querySelectorAll('.alert-section .htmx-container[hx-get]').forEach(el => {
                        htmx.process(el);
                    });
                }, 200);
            });
        },

        switchToOverview() {
            if (this.tab !== 'overview') {
                this.tab = 'overview';
                window.location.hash = '#overview';
            }

            // The map may have been initialized while this x-show panel was
            // hidden. Re-measure it after Alpine has restored the panel so
            // Leaflet requests the full tile grid and frames the IP markers.
            this.$nextTick(() => {
                if (typeof initializeAttackerMap === 'function') {
                    initializeAttackerMap().then(initialized => {
                        this.mapInitialized = Boolean(initialized);
                    });
                }
            });
        },

        switchToBanlist() {
            if (!this.authenticated) return;
            if (this.tab === 'banlist') return;  // Prevent duplicate loading
            this.tab = 'banlist';
            window.location.hash = '#banlist';
            this.$nextTick(() => {
                const container = document.getElementById('banlist-htmx-container');
                if (container && typeof htmx !== 'undefined') {
                    htmx.ajax('GET', `${this.dashboardPath}/htmx/banlist`, {
                        source: '#banlist-htmx-container', target: '#banlist-htmx-container',
                        swap: 'innerHTML'
                    });
                }
            });
        },

        switchToTimedOut() {
            if (!this.authenticated) return;
            if (this.tab === 'timedout') return;  // Prevent duplicate loading
            this.tab = 'timedout';
            window.location.hash = '#timedout';
            this.$nextTick(() => {
                const container = document.getElementById('timedout-htmx-container');
                if (container && typeof htmx !== 'undefined') {
                    htmx.ajax('GET', `${this.dashboardPath}/htmx/timedout`, {
                        source: '#timedout-htmx-container', target: '#timedout-htmx-container',
                        swap: 'innerHTML'
                    });
                }
            });
        },

        switchToTrackedIps() {
            if (!this.authenticated) return;
            if (this.tab === 'tracked-ips') return;  // Prevent duplicate loading
            this.tab = 'tracked-ips';
            window.location.hash = '#tracked-ips';
            this.$nextTick(() => {
                const container = document.getElementById('tracked-ips-htmx-container');
                if (container && typeof htmx !== 'undefined') {
                    htmx.ajax('GET', `${this.dashboardPath}/htmx/tracked-ips`, {
                        source: '#tracked-ips-htmx-container', target: '#tracked-ips-htmx-container',
                        swap: 'innerHTML'
                    });
                }
            });
        },

        switchToDeception() {
            if (!this.authenticated) return;
            if (this.tab === 'deception') return;  // Prevent duplicate loading
            this.tab = 'deception';
            window.location.hash = '#deception';
            this.$nextTick(() => {
                const container = document.getElementById('deception-htmx-container');
                if (container && typeof htmx !== 'undefined') {
                    htmx.ajax('GET', `${this.dashboardPath}/htmx/deception`, {
                        source: '#deception-htmx-container', target: '#deception-htmx-container',
                        swap: 'innerHTML'
                    });
                }
            });
        },

        switchToRules() {
            if (!this.authenticated) return;
            if (this.tab === 'rules') return;  // Prevent duplicate loading
            this.tab = 'rules';
            window.location.hash = '#rules';
            this.$nextTick(() => {
                const container = document.getElementById('rules-htmx-container');
                if (container && typeof htmx !== 'undefined') {
                    htmx.ajax('GET', `${this.dashboardPath}/htmx/rules`, {
                        source: '#rules-htmx-container', target: '#rules-htmx-container',
                        swap: 'innerHTML'
                    });
                }
            });
        },

        switchToWebhooks() {
            if (!this.authenticated) return;
            if (this.tab === 'webhooks') return;
            this.tab = 'webhooks';
            window.location.hash = '#webhooks';
            this.$nextTick(() => {
                const container = document.getElementById('webhooks-htmx-container');
                if (container && typeof htmx !== 'undefined') {
                    htmx.ajax('GET', `${this.dashboardPath}/htmx/webhooks`, {
                        source: '#webhooks-htmx-container', target: '#webhooks-htmx-container',
                        swap: 'innerHTML'
                    });
                }
            });
        },

        switchToAdvancedSearch() {
            if (this.tab === 'advanced-search') return;
            this.tab = 'advanced-search';
            window.location.hash = '#advanced-search';
        },

        switchToThreats() {
            if (this.tab === 'threats') return;
            this.tab = 'threats';
            window.location.hash = '#threats';
            this.$nextTick(() => {
                if (typeof loadCampaignsChart === 'function') {
                    loadCampaignsChart();
                }
                // Every panel, with its saved filters and grouping.
                threatPanelsLoadAll();
            });
        },

        async logout() {
            // Maintenance is privileged; never leave it open behind a logout.
            this.settingsModal.show = false;
            try {
                await fetch(`${this.dashboardPath}/api/auth/logout`, {
                    method: 'POST',
                    credentials: 'same-origin',
                });
            } catch {}
            this.authenticated = false;
            if (this.tab === 'banlist' || this.tab === 'tracked-ips' || this.tab === 'deception' || this.tab === 'rules' || this.tab === 'timedout' || this.tab === 'webhooks') this.switchToOverview();
        },

        promptAuth() {
            this.authModal = { show: true, password: '', error: '', loading: false };
            this.$nextTick(() => {
                if (this.$refs.authPasswordInput) this.$refs.authPasswordInput.focus();
            });
        },

        closeAuthModal() {
            this.authModal.show = false;
            this.authModal.password = '';
            this.authModal.error = '';
            this.authModal.loading = false;
        },

        exportUrl() {
            const params = new URLSearchParams({
                categories: (this.exportModal.categories.slice().sort()).join(','),
                fwtype: this.exportModal.fwtype,
            });
            if (this.exportModal.mergeBanlists) {
                params.set('merge_banlists', 'true');
            }
            if (this.exportModal.excludeCdn.length > 0) {
                params.set('exclude_cdn', this.exportModal.excludeCdn.slice().sort().join(','));
            }
            if (this.exportModal.maxLastSeenAge) {
                params.set('max_last_seen_age', this.exportModal.maxLastSeenAge);
            }
            return `${window.location.origin}${this.dashboardPath}/api/export-ips?${params}`;
        },

        async copyExportUrl(event) {
            const btn = event.currentTarget;
            const originalHTML = btn.innerHTML;
            const checkIcon = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" class="icon" fill="var(--ok)"><path d="M13.78 4.22a.75.75 0 0 1 0 1.06l-7.25 7.25a.75.75 0 0 1-1.06 0L2.22 9.28a.751.751 0 0 1 .018-1.042.751.751 0 0 1 1.042-.018L6 10.94l6.72-6.72a.75.75 0 0 1 1.06 0Z"/></svg>';
            try {
                await navigator.clipboard.writeText(this.exportUrl());
                btn.innerHTML = checkIcon;
            } catch {
                btn.style.color = krawlToken('--danger');
            }
            setTimeout(() => { btn.innerHTML = originalHTML; btn.style.color = ''; }, 1500);
        },

        async submitExport() {
            if (this.exportModal.categories.length === 0) {
                this.exportModal.error = 'Select at least one category';
                return;
            }
            this.exportModal.error = '';
            this.exportModal.loading = true;
            try {
                const params = new URLSearchParams({
                    categories: this.exportModal.categories.join(','),
                    fwtype: this.exportModal.fwtype,
                });
                if (this.exportModal.mergeBanlists) {
                    params.set('merge_banlists', 'true');
                }
                if (this.exportModal.excludeCdn.length > 0) {
                    params.set('exclude_cdn', this.exportModal.excludeCdn.join(','));
                }
                if (this.exportModal.maxLastSeenAge) {
                    params.set('max_last_seen_age', this.exportModal.maxLastSeenAge);
                }
                const resp = await fetch(`${this.dashboardPath}/api/export-ips?${params}`, {
                    credentials: 'same-origin',
                });
                if (!resp.ok) {
                    const data = await resp.json().catch(() => ({}));
                    this.exportModal.error = data.error || 'Export failed';
                    return;
                }
                const blob = await resp.blob();
                const disposition = resp.headers.get('Content-Disposition') || '';
                const match = disposition.match(/filename="?([^"]+)"?/);
                const filename = match ? match[1] : 'export.txt';
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = filename;
                document.body.appendChild(a);
                a.click();
                a.remove();
                URL.revokeObjectURL(url);
                this.exportModal.show = false;
            } catch (e) {
                this.exportModal.error = 'Network error';
            } finally {
                this.exportModal.loading = false;
            }
        },

        async submitAuth() {
            const password = this.authModal.password.trim();
            if (!password) {
                this.authModal.error = 'Please enter a password';
                return;
            }
            this.authModal.error = '';
            this.authModal.loading = true;
            try {
                const resp = await fetch(`${this.dashboardPath}/api/auth`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'same-origin',
                    body: JSON.stringify({ password }),
                });
                if (resp.ok) {
                    this.authenticated = true;
                    this.closeAuthModal();
                    this.switchToBanlist();
                } else {
                    const data = await resp.json().catch(() => ({}));
                    this.authModal.error = data.error || 'Invalid password';
                    this.authModal.password = '';
                    this.authModal.loading = false;
                    if (data.locked && data.retry_after) {
                        let remaining = data.retry_after;
                        const interval = setInterval(() => {
                            remaining--;
                            if (remaining <= 0) {
                                clearInterval(interval);
                                this.authModal.error = '';
                            } else {
                                this.authModal.error = `Too many attempts. Try again in ${remaining}s`;
                            }
                        }, 1000);
                    }
                }
            } catch {
                this.authModal.error = 'Authentication failed';
                this.authModal.loading = false;
            }
        },

        switchToIpInsight() {
            // Only allow switching if an IP is selected
            if (!this.insightIp) return;
            this.tab = 'ip-insight';
            window.location.hash = '#ip-insight/' + this.insightIp;
        },

        collapseSearch() {
            // Collapse the search results down to just the summary header.
            // The full results stay in the DOM so the summary can re-expand them.
            const results = document.querySelector('#search-results-container .search-results');
            if (results) results.classList.add('search-collapsed');
        },

        toggleSearchCollapse() {
            // Expand/collapse the search results when the summary header is clicked
            const results = document.querySelector('#search-results-container .search-results');
            if (results) results.classList.toggle('search-collapsed');
        },

        openIpInsight(ip) {
            // Collapse any open search results before switching to the insight tab
            this.collapseSearch();
            this.palette.open = false;

            // Close any popup overlaying the dashboard (campaign / similar
            // panel) when navigating to the IP insight tab.
            this.expandOverlay.show = false;

            // Set the IP and load the insight content. The IP rides in the
            // hash, so back/forward walk between inspected IPs and a reload
            // or a pasted link reopens the same one.
            this.insightIp = ip;
            this.tab = 'ip-insight';
            if (window.location.hash !== '#ip-insight/' + ip) {
                window.location.hash = '#ip-insight/' + ip;
            }

            // Load IP insight content via HTMX
            this.$nextTick(() => {
                const container = document.getElementById('ip-insight-htmx-container');
                if (container && typeof htmx !== 'undefined') {
                    htmx.ajax('GET', `${this.dashboardPath}/htmx/ip-insight/${encodeURIComponent(ip)}`, {
                        source: '#ip-insight-htmx-container', target: '#ip-insight-htmx-container',
                        swap: 'innerHTML'
                    });
                }
            });
        },

        async viewRawRequest(logId) {
            try {
                const resp = await fetch(
                    `${this.dashboardPath}/api/raw-request/${logId}`,
                    { cache: 'no-store' }
                );
                if (resp.status === 404) {
                    krawlModal.error('Raw request not available');
                    return;
                }
                const data = await resp.json();
                this.rawModal.content = data.raw_request || 'No content available';
                this.rawModal.detections = data.detections || [];
                this.rawModal.highlightedContent = this.highlightRawRequest(this.rawModal.content, this.rawModal.detections);
                this.rawModal.logId = logId;
                this.rawModal.hoverDetection = null;
                this.rawModal.pinnedDetection = null;
                const ctMatch = this.rawModal.content.match(/content-type:\s*([^\r\n]+)/i);
                if (ctMatch) {
                    const ct = ctMatch[1].trim().toLowerCase();
                    const nonFile = ['multipart/form-data', 'application/json', 'application/x-www-form-urlencoded', 'application/xml', 'application/xhtml+xml'];
                    const nonFileText = ['text/html', 'text/plain', 'text/css', 'text/javascript'];
                    const isText = ct.startsWith('text/');
                    this.rawModal.hasAttachments = ct.startsWith('multipart/form-data')
                        || (!nonFile.some(t => ct.startsWith(t)) && (!isText || !nonFileText.some(t => ct.startsWith(t))));
                } else {
                    this.rawModal.hasAttachments = false;
                }
                this.rawModal.show = true;
            } catch (err) {
                krawlModal.error('Failed to load raw request');
            }
        },

        // The rule card follows the hovered chip, falling back to the pinned one.
        currentDetection() {
            const index = this.rawModal.hoverDetection ?? this.rawModal.pinnedDetection;
            return index === null ? null : this.rawModal.detections[index] || null;
        },

        toggleDetectionPin(index) {
            this.rawModal.pinnedDetection = this.rawModal.pinnedDetection === index ? null : index;
            // Pinning a rule scrolls its first match to the top of the request:
            // the rule card overlays the lower part, so "nearest" lands under it.
            if (this.rawModal.pinnedDetection !== null) {
                const mark = document.querySelector(`.raw-request-content mark[data-det~="${index}"]`);
                const pre = mark && mark.closest('.raw-request-content');
                if (pre) {
                    const top = pre.scrollTop + mark.getBoundingClientRect().top - pre.getBoundingClientRect().top - 16;
                    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
                    pre.scrollTo({ top, behavior: reduce ? 'auto' : 'smooth' });
                }
            }
        },

        // Clicking a highlighted match pins (docks) its rule card.
        rawMarkClick(event) {
            const mark = event.target.closest('mark[data-det]');
            if (mark) this.toggleDetectionPin(Number(mark.dataset.det.split(' ')[0]));
        },

        // Light up the current rule's matches, dim the others.
        syncRawMarks(el) {
            const det = this.rawModal.hoverDetection ?? this.rawModal.pinnedDetection;
            el.classList.toggle('has-active-match', det !== null);
            for (const mark of el.querySelectorAll('mark[data-det]')) {
                mark.classList.toggle('is-active', det !== null && mark.dataset.det.split(' ').includes(String(det)));
            }
        },

        detectionSeverityBand(severity) {
            if (severity >= 9) return 'critical';
            if (severity >= 7) return 'high';
            if (severity >= 4) return 'medium';
            if (severity >= 1) return 'low';
            return 'unknown';
        },

        // T1059.004 -> https://attack.mitre.org/techniques/T1059/004/
        mitreUrl(technique) {
            return `https://attack.mitre.org/techniques/${technique.replace('.', '/')}/`;
        },

        cveUrl(cve) {
            return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;
        },

        escapeHtml(value) {
            return String(value)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        },

        // Where each rule's stored evidence occurs verbatim in the request.
        // YARA scans fields one at a time (some URL-decoded) and keeps only the
        // first matched string, so this searches the text rather than trusting
        // offsets; evidence that was decoded before matching finds no spot and
        // the rule card says so. Sets det.hits; returns non-overlapping
        // single-line ranges [start, end, [detIndex...]]: rules that matched
        // the exact same text share one mark, otherwise highest severity wins.
        findRawMatches(text, detections) {
            const lower = text.toLowerCase();
            const sameLength = lower.length === text.length;
            const ranges = [];
            detections.forEach((det, index) => {
                const needle = (det.matched_pattern || '').trim();
                det.hits = 0;
                if (needle.length < 2 || /[\r\n]/.test(needle)) return;
                // YARA strings are often nocase: fall back to a caseless search
                // when the exact one misses.
                let hay = text, pin = needle;
                if (!text.includes(needle) && sameLength && needle.toLowerCase().length === needle.length) {
                    hay = lower; pin = needle.toLowerCase();
                }
                // ponytail: capped at 50 marks per rule; a body made of one repeated token stays readable.
                for (let at = hay.indexOf(pin); at !== -1 && det.hits < 50; at = hay.indexOf(pin, at + pin.length)) {
                    det.hits++;
                    const end = at + pin.length;
                    const same = ranges.find(([s, e]) => s === at && e === end);
                    if (same) same[2].push(index);
                    else if (!ranges.some(([s, e]) => at < e && end > s)) ranges.push([at, end, [index]]);
                }
            });
            return ranges.sort((a, b) => a[0] - b[0]);
        },

        highlightRawRequest(rawRequest, detections = []) {
            // Private-use sentinels mark match bounds through escaping and the
            // token regexes, then become <mark>s. Strip any the attacker sent.
            let text = String(rawRequest).replace(/[\uE000-\uE002]/g, '\uFFFD');
            const ranges = this.findRawMatches(text, detections);
            for (let i = ranges.length - 1; i >= 0; i--) {
                const [start, end, dets] = ranges[i];
                text = text.slice(0, start) + `\uE000${dets.join(' ')}\uE001` + text.slice(start, end) + '\uE002' + text.slice(end);
            }
            const html = this._tokenizeRawRequest(text);
            return html
                .replace(/\uE000([\d ]+)\uE001/g, (_, dets) =>
                    `<mark class="raw-match sev-${this.detectionSeverityBand(detections[dets.split(' ')[0]].severity)}" data-det="${dets}">`)
                .replace(/\uE002/g, '</mark>');
        },

        _tokenizeRawRequest(rawRequest) {
            const escapedLines = this.escapeHtml(rawRequest).split(/\r?\n/);
            const requestLine = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+(HTTP\/\d(?:\.\d)?)$/i;
            const headerLine = /^([^:\s][^:]*):(.*)$/;

            return escapedLines.map((line, index) => {
                if (index === 0) {
                    return line.replace(
                        requestLine,
                        '<span class="raw-token-method">$1</span> <span class="raw-token-path">$2</span> <span class="raw-token-version">$3</span>'
                    );
                }

                if (!line.trim()) {
                    return '<span class="raw-token-separator"></span>';
                }

                return line.replace(
                    headerLine,
                    '<span class="raw-token-header">$1:</span><span class="raw-token-value">$2</span>'
                );
            }).join('\n');
        },

        closeRawModal() {
            this.rawModal.show = false;
            this.rawModal.content = '';
            this.rawModal.detections = [];
            this.rawModal.hoverDetection = null;
            this.rawModal.pinnedDetection = null;
            this.rawModal.highlightedContent = '';
            this.rawModal.logId = null;
            this.rawModal.attachments = [];
            this.rawModal.attachmentsShow = false;
            this.rawModal.hasAttachments = false;
        },

        async copyRawRequest(event) {
            if (!this.rawModal.content) return;
            const btn = event.currentTarget;
            const originalHTML = btn.innerHTML;
            const checkIcon = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" class="icon" fill="var(--ok)"><path d="M13.78 4.22a.75.75 0 0 1 0 1.06l-7.25 7.25a.75.75 0 0 1-1.06 0L2.22 9.28a.751.751 0 0 1 .018-1.042.751.751 0 0 1 1.042-.018L6 10.94l6.72-6.72a.75.75 0 0 1 1.06 0Z"/></svg>';
            try {
                await navigator.clipboard.writeText(this.rawModal.content);
                btn.innerHTML = checkIcon;
            } catch {
                btn.style.color = krawlToken('--danger');
            }
            setTimeout(() => { btn.innerHTML = originalHTML; btn.style.color = ''; }, 1500);
        },

        downloadRawRequest() {
            if (!this.rawModal.content) return;
            const blob = new Blob([this.rawModal.content], { type: 'text/plain' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `raw-request-${this.rawModal.logId || Date.now()}.txt`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        },

        async fetchAttachments() {
            if (this.rawModal.attachmentsShow) {
                this.rawModal.attachmentsShow = false;
                return;
            }
            if (this.rawModal.attachments.length > 0) {
                this.rawModal.attachmentsShow = true;
                return;
            }
            if (!this.rawModal.logId) return;
            try {
                const resp = await fetch(
                    `${this.dashboardPath}/api/attachments/${this.rawModal.logId}`,
                    { cache: 'no-store' }
                );
                const data = await resp.json();
                this.rawModal.attachments = data.attachments || [];
                this.rawModal.attachmentsShow = true;
            } catch (err) {
                krawlModal.error('Failed to load attachments');
            }
        },

        downloadAttachment(index, filename) {
            if (!this.rawModal.logId) return;
            const a = document.createElement('a');
            a.href = `${this.dashboardPath}/api/attachments/${this.rawModal.logId}/download/${index}`;
            a.download = filename || 'attachment';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            this.rawModal.attachmentsShow = false;
        },

        async viewPayload(logId, filename) {
            try {
                const resp = await fetch(
                    `${this.dashboardPath}/api/attachments/${logId}`,
                    { cache: 'no-store' }
                );
                const data = await resp.json();
                const list = data.attachments || [];
                let att = list.find(a => a.filename === filename);
                if (!att && list.length) att = list[0];
                if (!att) {
                    krawlModal.error('No file content available');
                    return;
                }
                const contentResp = await fetch(
                    `${this.dashboardPath}/api/attachments/${logId}/download/${att.index}`,
                    { cache: 'no-store' }
                );
                if (!contentResp.ok) throw new Error('download failed');
                this.fileModal.logId = logId;
                this.fileModal.index = att.index;
                this.fileModal.filename = att.filename || filename || 'file';
                this.fileModal.contentType = att.content_type || '';
                this.fileModal.size = formatBytes(att.size);
                const text = await contentResp.text();
                // A webshell upload is often a binary or a megabyte of packed
                // code: rendering it into a <pre> hangs the tab and tells the
                // reader nothing. Download is the way to inspect those.
                this.fileModal.binary = text.length > 512 * 1024
                    || /[\x00-\x08\x0E-\x1F]/.test(text.slice(0, 4096));
                this.fileModal.content = this.fileModal.binary ? '' : text;
                this.fileModal.show = true;
            } catch (err) {
                krawlModal.error('Failed to load file content');
            }
        },

        closeFileModal() {
            this.fileModal.show = false;
            this.fileModal.content = '';
            this.fileModal.filename = '';
            this.fileModal.contentType = '';
            this.fileModal.size = '';
            this.fileModal.logId = null;
            this.fileModal.index = null;
            this.fileModal.binary = false;
        },

        downloadPayloadFile() {
            if (this.fileModal.logId == null || this.fileModal.index == null) return;
            const a = document.createElement('a');
            a.href = `${this.dashboardPath}/api/attachments/${this.fileModal.logId}/download/${this.fileModal.index}`;
            a.download = this.fileModal.filename || 'file';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
        },

        colorizeUrl(url) {
            const catColors = krawlCategoryColors();
            const escaped = url.replace(/[&<>"']/g, function(m) {
                return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m];
            });
            let result = escaped;
            for (const [cat, color] of Object.entries(catColors)) {
                const re = new RegExp('(' + cat.replace(/_/g, '[_-]') + ')', 'gi');
                result = result.replace(re, '<span style="color:' + color + ';font-weight:600;">$1</span>');
            }
            return result;
        },
    }));
});

// Helper to access Alpine.js component data
function getAlpineData(selector) {
    const container = document.querySelector(selector);
    if (!container) return null;
    return Alpine.$data ? Alpine.$data(container) : (container._x_dataStack && container._x_dataStack[0]);
}

// Global function for opening IP Insight (used by map popups)
window.openIpInsight = function(ip) {
    const data = getAlpineData('[x-data="dashboardApp()"]');
    if (data && typeof data.openIpInsight === 'function') {
        data.openIpInsight(ip);
    }
};

// Rules panel: upload and delete YARA rule files (see custom_rules.py).
// Rule references come from uploaded and third-party rule files: link only
// http(s) URLs, mirroring the safe_url Jinja filter.
window.safeHref = function(url) {
    const value = String(url || '').trim();
    return /^https?:\/\//i.test(value) ? value : '';
};

// A rule card's match list failed to load: say so and offer a retry, instead
// of leaving "Loading matching requests…" up forever.
window.ruleMatchesFailed = function(el, event) {
    const status = event.detail && event.detail.xhr ? event.detail.xhr.status : 0;
    const reason = status === 404
        ? 'This rule is no longer loaded, so its matches are unavailable.'
        : status === 401
            ? 'Your session expired. Sign in again to see matches.'
            : 'Could not load matching requests.';
    el.innerHTML = '';
    const line = document.createElement('p');
    line.className = 'fs-sm rules-matches-error';
    line.textContent = reason + ' ';
    if (status !== 404 && status !== 401) {
        const retry = document.createElement('button');
        retry.type = 'button';
        retry.className = 'btn btn-sm';
        retry.textContent = 'Retry';
        retry.addEventListener('click', () => htmx.trigger(el, 'krawl:retry'));
        line.appendChild(retry);
    }
    el.appendChild(line);
};

// Turn a failed rules API response into a sentence the operator can act on;
// 401 and 413 come back as HTML, so never assume JSON.
async function rulesApiError(resp, action) {
    if (resp.status === 401) return 'Your dashboard session expired. Sign in again, then retry the ' + action + '.';
    if (resp.status === 413) return 'This file is larger than the server accepts. Split it into smaller rule files and upload them one by one.';
    try {
        const data = await resp.json();
        if (data && data.error) return data.error;
    } catch (_) { /* not JSON */ }
    return 'The ' + action + ' failed (HTTP ' + resp.status + '). Check the server log for details.';
}
const RULES_OFFLINE = 'Could not reach the server. Check your connection, then try again.';

window.rulesUploader = function() {
    const dashboardPath = document.querySelector('[x-data="dashboardApp()"]')?.__alpine_data?.dashboardPath || window.__DASHBOARD_PATH__ || '';
    const reloadPanel = () => htmx.ajax('GET', dashboardPath + '/htmx/rules', {
        source: '#rules-htmx-container', target: '#rules-htmx-container',
        swap: 'innerHTML'
    });
    // The success line outlives the panel reload that shows the new file.
    const flash = window.__rulesFlash || '';
    window.__rulesFlash = '';
    return {
        busy: false,
        error: '',
        message: flash,
        async upload(event) {
            const file = event.target.files[0];
            event.target.value = '';
            if (!file) return;
            this.busy = true;
            this.error = '';
            this.message = '';
            try {
                const resp = await fetch(dashboardPath + '/api/rules/upload', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'same-origin',
                    body: JSON.stringify({ filename: file.name, content: await file.text() }),
                });
                if (resp.ok) {
                    const data = await resp.json();
                    window.__rulesFlash = 'Loaded ' + data.rules.length + ' rule(s) from ' + data.filename + ': ' + data.rules.join(', ');
                    reloadPanel();
                } else {
                    this.error = await rulesApiError(resp, 'upload');
                }
            } catch (err) {
                this.error = RULES_OFFLINE;
            }
            this.busy = false;
        },
        async deleteRuleFile(filename) {
            if (!confirm('Delete ' + filename + ' and unload its rules?')) return;
            this.busy = true;
            this.error = '';
            try {
                const resp = await fetch(dashboardPath + '/api/rules/' + encodeURIComponent(filename), {
                    method: 'DELETE',
                    credentials: 'same-origin',
                });
                if (resp.ok) {
                    window.__rulesFlash = 'Deleted ' + filename + ' and unloaded its rules.';
                    reloadPanel();
                } else {
                    this.error = await rulesApiError(resp, 'delete');
                }
            } catch (err) {
                this.error = RULES_OFFLINE;
            }
            this.busy = false;
        },
    };
};

// Deception panel delete functions
window.reloadGeneratedPagesTable = function() {
    const dashboardPath = document.querySelector('[x-data="dashboardApp()"]')?.__alpine_data?.dashboardPath || window.__DASHBOARD_PATH__ || '';
    const htmxContainer = document.querySelector('#deception-htmx-container .htmx-container');
    if (htmxContainer && typeof htmx !== 'undefined') {
        const tableUrl = dashboardPath + '/htmx/generated-pages?page=1&sort_by=created_at&sort_order=desc';
        htmx.ajax('GET', tableUrl, {
            source: htmxContainer, target: htmxContainer,
            swap: 'innerHTML'
        });
    }
};



window.deleteSelectedPages = async function() {
    const dashboardPath = document.querySelector('[x-data="dashboardApp()"]')?.__alpine_data?.dashboardPath || window.__DASHBOARD_PATH__ || '';
    const container = document.getElementById('deception-htmx-container');

    if (!container) {
        krawlModal.error('Table not loaded. Please wait a moment.');
        return;
    }

    // Check if "select all pages" flag is set
    const selectAllFlag = container.dataset.selectAllPages === 'true';
    const checkboxes = container.querySelectorAll('input[name="page-checkbox"]:checked');
    const dateInput = document.getElementById('deception-date-filter');

    // Check if we have selected pages OR a date filter OR select all flag
    if (!selectAllFlag && checkboxes.length === 0 && (!dateInput || !dateInput.value)) {
        krawlModal.error('Please select at least one page to delete or set a date filter');
        return;
    }

    // Build delete request
    let url = dashboardPath + '/api/delete-generated-pages?';
    let confirmMsg = '';

    if (selectAllFlag) {
        // Delete ALL pages
        url += 'delete_all=true';
        confirmMsg = 'Delete ALL generated pages? This cannot be undone.';
    } else if (checkboxes.length > 0) {
        // Delete selected pages
        const ids = [];
        checkboxes.forEach(cb => {
            const val = cb.value || cb.getAttribute('value');
            if (val && val.trim()) {
                ids.push(val.trim());
            }
        });

        if (ids.length === 0) {
            console.error('No valid checkbox values found. Checkbox values:',
                Array.from(checkboxes).map(cb => ({ value: cb.value, attr: cb.getAttribute('value') })));
            krawlModal.error('No valid page IDs found. Please try again.');
            return;
        }

        const idsString = ids.join(',');
        url += 'ids=' + encodeURIComponent(idsString);
        confirmMsg = 'Delete ' + ids.length + ' selected page(s)? This cannot be undone.';
    } else if (dateInput && dateInput.value) {
        // Delete pages before specified date
        url += 'before_date=' + encodeURIComponent(dateInput.value);
        confirmMsg = 'Delete all pages created before ' + dateInput.value + '? This cannot be undone.';
    }

    const confirmed = await krawlModal.confirm(confirmMsg);
    if (!confirmed) return;

    fetch(url, { method: 'POST' })
        .then(response => response.text())
        .then(html => {
            container.innerHTML = html;
            // Reload table after a brief delay to ensure new DOM is ready
            setTimeout(window.reloadGeneratedPagesTable, 100);
        })
        .catch(error => {
            console.error('Delete error:', error);
            krawlModal.error('Error deleting pages');
        });
};

window.deleteAllPages = async function() {
    const dashboardPath = document.querySelector('[x-data="dashboardApp()"]')?.__alpine_data?.dashboardPath || window.__DASHBOARD_PATH__ || '';
    const confirmed = await krawlModal.confirm('Delete ALL generated pages? This cannot be undone.');
    if (!confirmed) return;
    const url = dashboardPath + '/api/delete-generated-pages?delete_all=true';

    fetch(url, { method: 'POST' })
        .then(response => response.text())
        .then(html => {
            document.getElementById('deception-htmx-container').innerHTML = html;
            // Reload table after a brief delay to ensure new DOM is ready
            setTimeout(window.reloadGeneratedPagesTable, 100);
        })
        .catch(error => {
            console.error('Delete error:', error);
            krawlModal.error('Error deleting pages');
        });
};

window.selectAllPages = function() {
    const selectAllCheckbox = document.getElementById('select-all-pages');
    if (!selectAllCheckbox) return;
    document.querySelectorAll('#deception-htmx-container input[name="page-checkbox"]').forEach(checkbox => {
        checkbox.checked = selectAllCheckbox.checked;
    });
};

window.downloadGeneratedPage = function(path) {
    const dashboardPath = window.__DASHBOARD_PATH__ || '';
    window.open(dashboardPath + '/api/download-generated-page?path=' + encodeURIComponent(path), '_blank');
};

window.deleteGeneratedPage = async function(path) {
    const dashboardPath = window.__DASHBOARD_PATH__ || '';
    const confirmed = await krawlModal.confirm('Delete this generated page? This cannot be undone.');
    if (!confirmed) return;
    fetch(dashboardPath + '/api/delete-generated-pages?ids=' + encodeURIComponent(path), { method: 'POST' })
        .then(response => response.text())
        .then(html => {
            document.getElementById('deception-htmx-container').innerHTML = html;
            setTimeout(window.reloadGeneratedPagesTable, 100);
        })
        .catch(error => {
            console.error('Delete error:', error);
            krawlModal.error('Error deleting page');
        });
};

window.deleteSearchGeneratedPage = async function(btn, path) {
    const dashboardPath = window.__DASHBOARD_PATH__ || '';
    const confirmed = await krawlModal.confirm('Delete "' + escapeHtml(path) + '"? This cannot be undone.');
    if (!confirmed) return;
    try {
        await fetch(dashboardPath + '/api/delete-generated-pages?ids=' + encodeURIComponent(path), { method: 'POST' });
        krawlModal.success('Deleted ' + escapeHtml(path));
        const row = btn.closest('tr');
        if (row) row.remove();
        const summary = document.querySelector('.search-results-summary');
        if (summary) {
            const match = summary.innerHTML.match(/and <strong>(\d+)<\/strong> deception page/);
            if (match) {
                const count = parseInt(match[1]) - 1;
                summary.innerHTML = summary.innerHTML.replace(
                    /and <strong>\d+<\/strong> deception page/,
                    'and <strong>' + count + '</strong> deception page' + (count !== 1 ? 's' : '')
                );
            }
        }
    } catch (error) {
        console.error('Delete error:', error);
        krawlModal.error('Error deleting page');
    }
};

// Toggle danger state on deception delete buttons based on conditions
window.toggleDeceptionBtnState = function() {
    const dateInput = document.getElementById('deception-date-filter');
    const container = document.getElementById('deception-htmx-container');
    const checked = document.querySelectorAll('#deception-htmx-container input[name="page-checkbox"]:checked');
    const selectAllFlag = container && container.dataset.selectAllPages === 'true';
    const hasSelection = checked.length > 0 || selectAllFlag;
    const hasDateFilter = dateInput && dateInput.value;

    const selectedBtn = document.getElementById('btn-delete-selected');
    if (selectedBtn) {
        selectedBtn.classList.toggle('deception-action-btn-danger', hasSelection || hasDateFilter);
    }

    const downloadBtn = document.getElementById('btn-download-selected');
    if (downloadBtn) {
        downloadBtn.classList.toggle('deception-action-btn-active', hasSelection || hasDateFilter);
    }
};

// Listen for checkbox changes inside HTMX-loaded deception table
document.addEventListener('change', function(e) {
    if (e.target.name === 'page-checkbox') {
        // If an individual checkbox is unchecked, clear the "select all" flag
        // This handles the case where user clicks Select All then unchecks some items
        const container = document.getElementById('deception-htmx-container');
        if (container && container.dataset.selectAllPages === 'true' && !e.target.checked) {
            delete container.dataset.selectAllPages;
            // Also uncheck the "Select All" checkbox to match the new state
            const selectAllCheckbox = document.getElementById('select-all-pages');
            if (selectAllCheckbox) {
                selectAllCheckbox.checked = false;
            }
        }
        toggleDeceptionBtnState();
    } else if (e.target.id === 'select-all-pages') {
        toggleDeceptionBtnState();
    }
});

window.downloadSelectedPages = function() {
    const dashboardPath = window.__DASHBOARD_PATH__ || '';
    const container = document.getElementById('deception-htmx-container');
    if (!container) return;

    // Check if "select all pages" flag is set
    const selectAllFlag = container.dataset.selectAllPages === 'true';
    const checkboxes = container.querySelectorAll('input[name="page-checkbox"]:checked');
    const dateInput = document.getElementById('deception-date-filter');

    console.log('Download: Select all flag:', selectAllFlag);
    console.log('Download: Found', checkboxes.length, 'selected pages');
    console.log('Download: Date filter value:', dateInput ? dateInput.value : 'not found');

    // Check if we have selected pages OR a date filter OR select all flag
    if (!selectAllFlag && checkboxes.length === 0 && (!dateInput || !dateInput.value)) {
        krawlModal.error('Please select at least one page to download or set a date filter');
        return;
    }

    let url = dashboardPath + '/api/download-generated-pages-zip?';

    if (selectAllFlag) {
        // Download ALL pages
        console.log('Download: Using select all');
        url += 'select_all=true';
    } else if (checkboxes.length > 0) {
        // Download selected pages as ZIP
        const paths = Array.from(checkboxes).map(cb => cb.value).filter(p => p && p.trim()).join(',');
        if (!paths) {
            krawlModal.error('No valid pages selected');
            return;
        }
        console.log('Download: Using paths:', paths);
        url += 'paths=' + encodeURIComponent(paths);
    } else if (dateInput && dateInput.value) {
        // Download pages before specified date
        console.log('Download: Using date:', dateInput.value);
        url += 'before_date=' + encodeURIComponent(dateInput.value);
    }

    console.log('Download URL:', url);

    fetch(url, { method: 'POST' })
        .then(response => {
            console.log('Download response status:', response.status);
            if (!response.ok) {
                return response.json().then(data => {
                    throw new Error(data.error || 'Download failed');
                });
            }
            return response.blob();
        })
        .then(blob => {
            console.log('Download: Got blob of size:', blob.size);
            // Create download link
            const downloadUrl = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = downloadUrl;
            a.download = 'deception_pages.zip';
            document.body.appendChild(a);
            a.click();
            window.URL.revokeObjectURL(downloadUrl);
            document.body.removeChild(a);
        })
        .catch(err => {
            console.error('Download error:', err);
            krawlModal.error('Failed to download: ' + err.message);
        });
};

// Upload page modal handlers
const _allowedUploadExts = ['.html', '.htm', '.xml', '.json', '.txt', '.css', '.js', '.zip'];

function _getAlpineData() {
    const el = document.querySelector('[x-data="dashboardApp()"]');
    return el && el._x_dataStack ? el._x_dataStack[0] : null;
}

window.openUploadModal = function() {
    const app = _getAlpineData();
    if (!app) return;
    Object.assign(app.uploadModal, { show: true, path: '', fileName: '', fileContent: '', error: '', success: '', loading: false, dragging: false });
};

window.openPageScripts = async function(path) {
    const app = _getAlpineData();
    if (!app) return;
    try {
        const resp = await fetch(`${window.__DASHBOARD_PATH__}/api/generated-page-scripts?path=${encodeURIComponent(path)}`);
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error);
        Object.assign(app.scriptModal, { show: true, path, customJs: data.custom_js, allowScripts: data.allow_scripts, error: '', loading: false });
    } catch (error) {
        krawlModal.error(escapeHtml(error.message || 'Could not load the page settings'));
    }
};

window.submitPageScripts = async function() {
    const app = _getAlpineData();
    if (!app) return;
    const modal = app.scriptModal;
    modal.error = '';
    modal.loading = true;
    try {
        const resp = await fetch(`${window.__DASHBOARD_PATH__}/api/generated-page-scripts`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ path: modal.path, custom_js: modal.customJs, allow_scripts: modal.allowScripts }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error);
        modal.show = false;
        krawlModal.toast('Page JavaScript saved');
        window.reloadGeneratedPagesTable();
    } catch (error) {
        modal.error = error.message || 'Could not save';
    }
    modal.loading = false;
};

window.handleUploadFile = function(event) {
    const file = event.target.files[0];
    if (file) _processUploadFile(file);
};

window.handleUploadDrop = function(event) {
    const file = event.dataTransfer.files[0];
    if (file) _processUploadFile(file);
};

function _processUploadFile(file) {
    const app = _getAlpineData();
    if (!app) return;
    const ext = '.' + file.name.split('.').pop().toLowerCase();
    if (!_allowedUploadExts.includes(ext)) {
        app.uploadModal.error = 'Unsupported file type. Use: ' + _allowedUploadExts.join(', ');
        app.uploadModal.fileName = '';
        app.uploadModal.fileContent = '';
        return;
    }
    
    // Handle ZIP files
    if (ext === '.zip') {
        _processZipFile(file);
        return;
    }

    app.uploadModal.error = '';
    app.uploadModal.fileName = file.name;

    const reader = new FileReader();
    reader.onload = function(e) {
        app.uploadModal.fileContent = e.target.result;
        // Auto-fill path from filename if empty
        if (!app.uploadModal.path) {
            app.uploadModal.path = file.name;
        }
    };
    reader.readAsText(file);
}

async function _processZipFile(file) {
    const app = _getAlpineData();
    if (!app) return;

    try {
        // Load JSZip library if not already loaded
        if (typeof JSZip === 'undefined') {
            await _loadJSZip();
        }

        const reader = new FileReader();
        reader.onload = async function(e) {
            try {
                const zip = new JSZip();
                const zipData = await zip.loadAsync(e.target.result);
                
                const pages = {};
                const htmlExts = ['.html', '.htm', '.xml', '.json', '.txt', '.css', '.js'];
                let fileCount = 0;
                const filePaths = [];

                // First pass: collect all valid file paths
                for (const [filename, file] of Object.entries(zipData.files)) {
                    // Skip directories
                    if (file.dir) continue;

                    // Skip macOS system files and folders
                    if (filename.startsWith('__MACOSX/') || filename.endsWith('.DS_Store')) continue;

                    const fileExt = '.' + filename.split('.').pop().toLowerCase();
                    if (!htmlExts.includes(fileExt)) continue;

                    filePaths.push(filename);
                }

                if (filePaths.length === 0) {
                    app.uploadModal.error = 'No supported HTML files found in ZIP';
                    return;
                }

                // Check if all files share a common first directory (ZIP wrapper)
                let stripFirstDir = false;
                const firstPathParts = filePaths[0].split('/');
                if (firstPathParts.length > 1) {
                    const firstDir = firstPathParts[0];
                    // If all files start with the same first directory, strip it
                    if (filePaths.every(p => p.startsWith(firstDir + '/'))) {
                        stripFirstDir = true;
                    }
                }

                // Second pass: process files
                for (const filename of filePaths) {
                    fileCount++;

                    try {
                        const fileObj = zipData.files[filename];
                        const content = await fileObj.async('text');
                        
                        // Strip first directory if it's a wrapper
                        let finalPath = filename;
                        if (stripFirstDir) {
                            const parts = filename.split('/');
                            finalPath = parts.slice(1).join('/');
                        }
                        
                        // Decode double underscores to forward slashes (path encoding from filenames)
                        finalPath = finalPath.replace(/__/g, '/');
                        
                        // Ensure path starts with /
                        finalPath = '/' + finalPath.replace(/\\/g, '/');
                        pages[finalPath] = content;
                    } catch (err) {
                        console.warn(`Failed to read file ${filename}: ${err}`);
                    }
                }

                app.uploadModal.error = '';
                app.uploadModal.fileName = file.name + ` (${Object.keys(pages).length} files)`;
                app.uploadModal.fileContent = JSON.stringify(pages);
                app.uploadModal.path = '__ZIP_UPLOAD__';  // Special marker for ZIP
            } catch (err) {
                app.uploadModal.error = 'Failed to extract ZIP: ' + err.message;
            }
        };
        reader.readAsArrayBuffer(file);
    } catch (err) {
        app.uploadModal.error = 'Failed to process ZIP: ' + err.message;
    }
}

function _loadJSZip() {
    return new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.src = `${window.__DASHBOARD_PATH__}/static/vendor/js/jszip.min.js`;
        script.onload = resolve;
        script.onerror = () => reject(new Error('Failed to load JSZip library'));
        document.head.appendChild(script);
    });
}

window.submitUploadPage = async function() {
    const app = _getAlpineData();
    if (!app) return;
    const modal = app.uploadModal;
    modal.error = '';
    modal.success = '';

    if (!modal.fileContent) { modal.error = 'Please select a file'; return; }

    modal.loading = true;
    const dashboardPath = window.__DASHBOARD_PATH__ || '';

    try {
        // Check if this is a ZIP upload (marked with __ZIP_UPLOAD__)
        if (modal.path === '__ZIP_UPLOAD__') {
            const pages = JSON.parse(modal.fileContent);
            const resp = await fetch(dashboardPath + '/api/upload-generated-pages-bulk', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'same-origin',
                body: JSON.stringify({ pages: pages }),
            });
            const data = await resp.json();
            if (resp.ok) {
                modal.success = `Uploaded ${data.uploaded} pages from ZIP`;
                if (data.errors && data.errors.length > 0) {
                    modal.success += ` (${data.errors.length} errors)`;
                }
                modal.error = '';
                // Reset form after short delay
                setTimeout(() => {
                    modal.show = false;
                    if (typeof window.reloadGeneratedPagesTable === 'function') {
                        window.reloadGeneratedPagesTable();
                    }
                }, 1200);
            } else {
                modal.error = data.error || 'Upload failed';
            }
        } else {
            // Single file upload
            let path = modal.path.trim();
            if (!path) { modal.error = 'Please enter a path'; return; }

            // Ensure path starts with /
            if (!path.startsWith('/')) path = '/' + path;

            const resp = await fetch(dashboardPath + '/api/upload-generated-page', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'same-origin',
                body: JSON.stringify({ path: path, content: modal.fileContent }),
            });
            const data = await resp.json();
            if (resp.ok) {
                modal.success = 'Page uploaded to ' + path;
                modal.error = '';
                // Reset form after short delay
                setTimeout(() => {
                    modal.show = false;
                    if (typeof window.reloadGeneratedPagesTable === 'function') {
                        window.reloadGeneratedPagesTable();
                    }
                }, 1200);
            } else {
                modal.error = data.error || 'Upload failed';
            }
        }
    } catch (err) {
        modal.error = 'Request failed: ' + err.message;
    }
    modal.loading = false;
};

// D3 force graph for Targeted Domains. The popup is HTMX-swapped, so each
// simulation is stopped before its SVG is replaced.
(function setupDomainMaps() {
    const activeMaps = new WeakMap();

    function init(map) {
        if (activeMaps.has(map) || typeof d3 === 'undefined') return;
        const svgElement = map.querySelector('.domain-map-svg');
        const dataElement = map.querySelector('.domain-map-data');
        if (!svgElement || !dataElement) return;
        const data = JSON.parse(dataElement.textContent);
        const width = svgElement.clientWidth || map.clientWidth || 700;
        const height = svgElement.clientHeight || 420;
        const nodes = data.nodes.map(node => ({
            id: node.domain,
            label: node.label,
            depth: node.depth,
            observed: node.observed,
            ownCount: node.own_count,
            total: node.total,
            isCurrent: node.domain === data.root,
            x: width / 2 + (node.x - 500) * 0.65,
            y: height / 2 + (node.y - 450) * 0.65,
        }));
        const edges = data.edges.map(edge => ({ source: edge.source, target: edge.target }));
        const svg = d3.select(svgElement).attr('viewBox', `0 0 ${width} ${height}`);
        svg.selectAll('*').remove();
        const canvas = svg.append('g').attr('class', 'domain-map-canvas');
        const zoom = d3.zoom().scaleExtent([0.25, 3]).on('zoom', event => {
            canvas.attr('transform', event.transform);
        });
        svg.call(zoom);

        const marker = svg.append('defs').append('marker')
            .attr('id', 'domain-map-arrow')
            .attr('viewBox', '0 0 10 10')
            .attr('refX', 18).attr('refY', 5)
            .attr('markerWidth', 6).attr('markerHeight', 6)
            .attr('orient', 'auto-start-reverse');
        marker.append('path').attr('d', 'M2 1L8 5L2 9');

        const linkForce = d3.forceLink(edges).id(node => node.id).distance(120).strength(0.6);
        const simulation = d3.forceSimulation(nodes)
            .force('link', linkForce)
            .force('charge', d3.forceManyBody().strength(-280))
            .force('center', d3.forceCenter(width / 2, height / 2))
            .force('collide', d3.forceCollide(30));

        const edge = canvas.append('g').selectAll('path')
            .data(edges).join('path')
            .attr('class', 'domain-map-edge')
            .attr('marker-end', 'url(#domain-map-arrow)');
        const node = canvas.append('g').selectAll('g')
            .data(nodes).join('g')
            .attr('class', d => `domain-map-node ${d.isCurrent ? 'is-current' : d.observed ? 'is-internal' : 'is-external'} depth-${Math.min(d.depth, 3)}`)
            .attr('data-domain', d => d.id)
            .attr('tabindex', d => d.observed ? 0 : null)
            .attr('role', d => d.observed ? 'link' : null)
            .attr('aria-label', d => d.observed ? `Inspect ${d.id}, ${d.ownCount} requests` : null)
            .on('click', (event, d) => {
                if (d.observed && !event.defaultPrevented) {
                    openArtifactInvestigation('domain', d.id);
                }
            })
            .on('keydown', (event, d) => {
                if (d.observed && (event.key === 'Enter' || event.key === ' ')) {
                    event.preventDefault();
                    openArtifactInvestigation('domain', d.id);
                }
            })
            .call(d3.drag()
                .on('start', function(event, d) {
                    if (!event.active) simulation.alphaTarget(0.3).restart();
                    d.fx = d.x;
                    d.fy = d.y;
                    d3.select(this).classed('is-dragging', true);
                })
                .on('drag', (event, d) => {
                    d.fx = event.x;
                    d.fy = event.y;
                })
                .on('end', function(event, d) {
                    if (!event.active) simulation.alphaTarget(0);
                    d.fx = null;
                    d.fy = null;
                    d3.select(this).classed('is-dragging', false);
                }));
        node.append('circle').attr('r', d => d.isCurrent ? 14 : 10);
        node.append('text')
            .attr('x', d => d.isCurrent ? 18 : 14)
            .text(d => d.label.length > 22 ? `${d.label.slice(0, 21)}…` : d.label);
        node.append('title').text(d => `${d.id}\n${d.ownCount} direct requests` +
            (d.total !== d.ownCount ? `\n${d.total} including branches` : ''));

        simulation.on('tick', () => {
            edge.attr('d', d => {
                const sx = d.source.x, sy = d.source.y;
                const tx = d.target.x, ty = d.target.y;
                return `M${sx},${sy} Q${(sx + tx) / 2},${(sy + ty) / 2 - 30} ${tx},${ty}`;
            });
            node.attr('transform', d => `translate(${d.x},${d.y})`);
        });
        const observer = new ResizeObserver(() => {
            const nextWidth = svgElement.clientWidth;
            const nextHeight = svgElement.clientHeight;
            if (!nextWidth || !nextHeight ||
                (nextWidth === Number(svg.attr('data-width')) && nextHeight === Number(svg.attr('data-height')))) return;
            svg.attr('viewBox', `0 0 ${nextWidth} ${nextHeight}`)
                .attr('data-width', nextWidth).attr('data-height', nextHeight);
            simulation.force('center', d3.forceCenter(nextWidth / 2, nextHeight / 2));
            simulation.alpha(0.3).restart();
        });
        svg.attr('data-width', width).attr('data-height', height);
        observer.observe(svgElement);
        activeMaps.set(map, { simulation, observer });
        map._domainMap = { simulation, nodes, edges, svg: svgElement };
    }

    function initAll() {
        document.querySelectorAll('.domain-map').forEach(init);
    }
    document.addEventListener('htmx:beforeSwap', event => {
        const target = event.detail?.target;
        if (!target) return;
        const maps = target.matches?.('.domain-map') ? [target] : target.querySelectorAll('.domain-map');
        maps.forEach(map => {
            const entry = activeMaps.get(map);
            if (!entry) return;
            entry.simulation.stop();
            entry.observer.disconnect();
            activeMaps.delete(map);
            delete map._domainMap;
        });
    });
    document.addEventListener('htmx:afterSwap', initAll);
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initAll);
    } else {
        initAll();
    }
})();

// === Threats tab panels: inline filters ===
// The search box and the 2+ IPs toggle live outside the swapped fragment so
// typing never loses focus. The fragment carries the rest of the state (sort,
// attack type, page size) on its .threat-table root, and every reload reads
// it back. Like the Attacks tab, each panel's filters and the Campaigns
// grouping survive a reload (localStorage, per browser).
const THREATS_STORE = 'krawl.threats.filters';

function _threatsLoad() {
    try { return JSON.parse(localStorage.getItem(THREATS_STORE)) || {}; } catch (_) { return {}; }
}

function _threatsSave(store) {
    try { localStorage.setItem(THREATS_STORE, JSON.stringify(store)); } catch (_) { /* private mode */ }
}

// === Threats tab shared filter ===
// Period, Only/Hide terms and attack type for Campaign activity and the
// Campaigns panel (either grouping), like the Attacks tab's bar.
const THREATS_SPANS = [1, 7, 30];
const _threatsDefaults = () => ({ days: 1, offset: 0, type: null, search: [], exclude: [] });

// Saved state is user-editable storage: keep only well-formed fields.
function _threatsValid(saved) {
    const out = {}, terms = v => (Array.isArray(v) ? [...new Set(v.filter(t => typeof t === 'string').map(t => t.trim().slice(0, 200)).filter(Boolean))].slice(0, 10) : []);
    if (!saved || typeof saved !== 'object') return out;
    if (THREATS_SPANS.includes(saved.days)) out.days = saved.days;
    if (Number.isInteger(saved.offset) && saved.offset >= 0 && saved.offset < 3650) out.offset = saved.offset;
    if (typeof saved.type === 'string' && /^[\w.-]{1,64}$/.test(saved.type)) out.type = saved.type;
    out.search = terms(saved.search);
    out.exclude = terms(saved.exclude);
    return out;
}
window.threatsState = Object.assign(_threatsDefaults(), _threatsValid(_threatsLoad().state));

function threatsFilterParams() {
    const s = threatsState, p = new URLSearchParams({ days: s.days, offset: s.offset });
    if (s.search.length) p.set('search', s.search.join(','));
    if (s.exclude.length) p.set('exclude', s.exclude.join(','));
    if (s.type) p.set('attack_type', s.type);
    return p;
}

function setThreatsState(patch) {
    Object.assign(threatsState, patch);
    const store = _threatsLoad();
    store.state = threatsState;
    _threatsSave(store);
    renderThreatsBar();
    const app = typeof _getAlpineData === 'function' ? _getAlpineData() : null;
    if (!app || app.tab !== 'threats') return;
    if (typeof loadCampaignsChart === 'function') loadCampaignsChart();
    document.querySelectorAll('.threat-panel[data-threats-shared]').forEach(_threatPanelReload);
}

// Arrows: +1 steps back one span (older), -1 towards now.
function shiftThreatsPeriod(direction) {
    setThreatsState({ offset: Math.max(0, threatsState.offset + direction) });
}

let _threatsNot = false;

function setThreatsMode(hide) {
    _threatsNot = !!hide;
    _threatsSyncControls();
    document.getElementById('threats-search')?.focus();
}

// Enter adds the typed text as a term; terms stack. Escape clears the box.
function threatsSearchKey(e, input) {
    if (e.key === 'Escape') { input.value = ''; return; }
    if (e.key !== 'Enter') return;
    e.preventDefault();
    const term = input.value.trim().slice(0, 200);
    if (!term) return;
    input.value = '';
    const key = _threatsNot ? 'exclude' : 'search';
    if (!threatsState[key].includes(term)) setThreatsState({ [key]: [...threatsState[key], term].slice(0, 10) });
}

let _threatsTypesLoaded = false;
function _threatsLoadTypes() {
    if (_threatsTypesLoaded) return;
    _threatsTypesLoaded = true;
    fetch(`${window.__DASHBOARD_PATH__ || ''}/htmx/attack-types-list`)
        .then(r => (r.ok ? r.json() : { attack_types: [] }))
        .then(data => {
            const sel = document.getElementById('threats-type');
            if (!sel) return;
            const types = (Array.isArray(data.attack_types) ? data.attack_types : []).filter(t => !sel.querySelector(`option[value="${CSS.escape(t)}"]`));
            sel.append(...types.map(t => new Option(krawlAttackLabel(t), t)));
            _threatsSyncControls();
        })
        .catch(() => { _threatsTypesLoaded = false; });
}

function _threatsSyncControls() {
    for (const [id, on] of [['threats-mode-only', !_threatsNot], ['threats-mode-hide', _threatsNot]]) {
        const b = document.getElementById(id);
        if (b) { b.setAttribute('aria-checked', String(on)); b.classList.toggle('active', on); }
    }
    const input = document.getElementById('threats-search');
    if (input) {
        input.classList.toggle('is-not', _threatsNot);
        input.placeholder = _threatsNot ? 'Hide campaigns containing… Enter to add' : 'Show only campaigns containing… Enter to add';
    }
    const type = document.getElementById('threats-type');
    if (type) {
        const t = threatsState.type;
        if (t && !type.querySelector(`option[value="${CSS.escape(t)}"]`)) type.append(new Option(krawlAttackLabel(t), t));
        type.value = t || '';
    }
}

function renderThreatsBar() {
    const s = threatsState;
    document.querySelectorAll('#threats-span [data-days]').forEach(b => {
        const on = Number(b.dataset.days) === s.days;
        b.classList.toggle('active', on);
        b.setAttribute('aria-pressed', String(on));
    });
    _threatsSyncControls();
    const pills = document.getElementById('threats-pills');
    if (!pills || typeof _attacksPill !== 'function') return;
    const pill = (key, value, patch, flip) => _attacksPill(key, value, patch, null, flip, setThreatsState, 'threats');
    const swap = (t, from, to) => ({ [from]: s[from].filter(x => x !== t), [to]: s[to].includes(t) ? s[to] : [...s[to], t].slice(0, 10) });
    const list = [];
    if (s.type) list.push(pill('type', krawlAttackLabel(s.type), { type: null }));
    s.search.forEach(t => list.push(pill('only', t, { search: s.search.filter(x => x !== t) }, swap(t, 'search', 'exclude'))));
    s.exclude.forEach(t => list.push(pill('hide', t, { exclude: s.exclude.filter(x => x !== t) }, swap(t, 'exclude', 'search'))));
    if (list.length > 1) {
        const all = document.createElement('button');
        all.type = 'button';
        all.className = 'applied-clear-all';
        all.textContent = 'Clear all';
        all.onclick = () => { setThreatsState({ type: null, search: [], exclude: [] }); document.querySelector('#threats-span .active')?.focus(); };
        list.push(all);
    }
    if (!list.length) {
        const empty = document.createElement('span');
        empty.className = 'applied-empty';
        empty.textContent = 'No filters. Add them from Campaign activity or a type chip.';
        list.push(empty);
    }
    pills.replaceChildren(...list);
}

// A panel's filters, without the page: a reload starts on page 1. The shared
// Campaigns panel takes the tab-wide filter instead of its own search and type.
function _threatPanelParams(panel) {
    const shared = panel.hasAttribute('data-threats-shared');
    const params = shared ? threatsFilterParams() : new URLSearchParams();
    const search = panel.querySelector('.panel-search');
    if (search && search.value.trim()) params.set('search', search.value.trim());
    const state = panel.querySelector('.htmx-container .threat-table');
    // Before the first fetch there is no fragment yet: fall back to what was saved.
    const saved = new URLSearchParams(state ? '' : (_threatsLoad().panels || {})[panel.dataset.endpoint] || '');
    const keys = { sortBy: 'sort_by', sortOrder: 'sort_order', pageSize: 'page_size' };
    if (!shared) keys.attackType = 'attack_type';
    for (const [prop, key] of Object.entries(keys)) {
        const value = state ? state.dataset[prop] : saved.get(key);
        if (value) params.set(key, value);
    }
    const twoIps = panel.querySelector('[data-min-ips]');
    if (twoIps && twoIps.getAttribute('aria-pressed') === 'true') params.set('min_ips', '2');
    return params;
}

// Every htmx.ajax call passes `source`: without it htmx uses <body> for all of
// them and keeps only the last queued request, so of three panels loading at
// once the middle one was never fetched (Captured files on the Threats tab).
function _threatPanelReload(panel) {
    const container = panel.querySelector('.htmx-container');
    if (!container || typeof htmx === 'undefined') return;
    const params = _threatPanelParams(panel);
    params.set('page', '1');
    const dashboardPath = window.__DASHBOARD_PATH__ || '';
    htmx.ajax('GET', `${dashboardPath}/htmx/${panel.dataset.endpoint}?${params}`, {
        source: container, target: container,
        swap: 'innerHTML',
    });
}

// Every swap (sort header, type chip, page size, search) records the panel.
document.addEventListener('htmx:afterSwap', (event) => {
    const panel = event.target.closest && event.target.closest('.threat-panel[data-endpoint]');
    if (!panel || !event.target.classList.contains('htmx-container')) return;
    const store = _threatsLoad();
    store.panels = store.panels || {};
    const params = _threatPanelParams(panel);
    if (panel.hasAttribute('data-threats-shared')) {
        for (const k of [...threatsFilterParams().keys()]) params.delete(k);
    }
    store.panels[panel.dataset.endpoint] = params.toString();
    if (panel.querySelector('[data-group-endpoint]')) store.campaignsGroup = panel.dataset.endpoint;
    _threatsSave(store);
    const more = panel.querySelector('.facet-more');
    if (more && store.facetsOpen) _setThreatFacets(more, true);
});

function _setThreatFacets(btn, open) {
    btn.closest('.facet-row').classList.toggle('is-open', open);
    btn.setAttribute('aria-expanded', String(open));
    btn.textContent = open ? 'Fewer' : btn.dataset.more;
}

// "+N more" type chips: the choice survives reloads like the other filters.
window.toggleThreatFacets = function(btn) {
    const open = btn.getAttribute('aria-expanded') !== 'true';
    _setThreatFacets(btn, open);
    const store = _threatsLoad();
    store.facetsOpen = open;
    _threatsSave(store);
};

// Put the saved search text, 2+ IPs toggle and grouping back on the panels
// (once per page load, before their first fetch), then load every panel.
let _threatsRestored = false;
function threatPanelsLoadAll() {
    const store = _threatsLoad();
    renderThreatsBar();
    _threatsLoadTypes();
    for (const panel of document.querySelectorAll('.threat-panel[data-endpoint]')) {
        if (!_threatsRestored) {
            const group = panel.querySelector(`[data-group-endpoint="${store.campaignsGroup}"]`);
            if (group) _threatPanelSetGroup(group);
            const saved = new URLSearchParams((store.panels || {})[panel.dataset.endpoint] || '');
            const search = panel.querySelector('.panel-search');
            if (search && !search.value) search.value = saved.get('search') || '';
            const shared = panel.querySelector('[data-min-ips]');
            if (shared && saved.get('min_ips')) {
                shared.setAttribute('aria-pressed', 'true');
                shared.classList.add('active');
            }
        }
        _threatPanelReload(panel);
    }
    _threatsRestored = true;
}

window.threatPanelSearch = function(input) {
    clearTimeout(input._threatTimer);
    input._threatTimer = setTimeout(() => _threatPanelReload(input.closest('.threat-panel')), 300);
};

// Campaigns panel: Campaign / Target grouping swaps the panel's endpoint.
// Each grouping keeps its own saved sort and type filter.
function _threatPanelSetGroup(btn) {
    const panel = btn.closest('.threat-panel');
    panel.dataset.endpoint = btn.dataset.groupEndpoint;
    for (const b of btn.parentElement.querySelectorAll('[data-group-endpoint]')) {
        const on = b === btn;
        b.classList.toggle('active', on);
        b.setAttribute('aria-checked', on ? 'true' : 'false');
    }
    // The previous grouping's fragment must not lend its sort to the new one.
    const state = panel.querySelector('.htmx-container .threat-table');
    if (state) state.remove();
}

window.threatPanelGroupBy = function(btn) {
    const panel = btn.closest('.threat-panel');
    if (panel.dataset.endpoint === btn.dataset.groupEndpoint) return;
    _threatPanelSetGroup(btn);
    _threatPanelReload(panel);
};

window.threatPanelToggleShared = function(btn) {
    const on = btn.getAttribute('aria-pressed') !== 'true';
    btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    btn.classList.toggle('active', on);
    _threatPanelReload(btn.closest('.threat-panel'));
};

// === Expand overlay for Top X tables ===
window.openExpandOverlay = function(title, endpoint, pageSize, cluster, searchVal) {
    const app = _getAlpineData();
    if (!app) return;
    Object.assign(app.expandOverlay, {
        show: true, title: title, endpoint: endpoint,
        pageSize: pageSize || 25, search: searchVal || '',
        categories: [], honeypotOnly: false,
        method: '', attackType: '', excludes: [], invert: false, attackTypes: [],
        ipFilter: '', cluster: cluster || '', artifactKind: '', artifactValue: '',
        // Only the Attacks tab's overlay shares its state; elsewhere it stays all-time.
        shared: endpoint === 'attacks' && app.tab === 'attacks',
    });
    if (app.expandOverlay.shared) {
        app.expandOverlay.search = '';
        if (searchVal) attacksAddTerm(searchVal, false);
        else _syncAttacksOverlay(app);
    } else {
        _reloadExpandOverlay();
    }
    if (endpoint === 'attacks') _loadExpandAttackTypes();
};

// Attacks overlay edits go through the shared state, which reloads the overlay.
function _attacksOverlay() {
    const app = _getAlpineData();
    return app && app.expandOverlay.endpoint === 'attacks' && app.expandOverlay.shared ? app.expandOverlay : null;
}

window.openArtifactInvestigation = function(kind, value) {
    if (!['domain', 'file', 'asset'].includes(kind) || !value) return;
    const app = _getAlpineData();
    if (!app) return;
    const titles = { domain: 'Targeted Domain', file: 'Captured File', asset: 'Asset' };
    Object.assign(app.expandOverlay, {
        show: true, title: titles[kind], endpoint: 'artifact',
        artifactKind: kind, artifactValue: value,
        search: '', ipFilter: '', cluster: '', shared: false,
    });
    _reloadExpandOverlay();
};

window.jumpToPath = function(event) {
    if (!window.openExpandOverlay) return;
    const path = (event.currentTarget.getAttribute('data-path') || '').trim();
    openExpandOverlay('Attacks on ' + path, 'attacks', 25, '', path);
};

window.triggerExpandSearch = function() {
    const ov = _attacksOverlay();
    // On the tab, typed text waits for Enter (terms stack); the type applies at once.
    if (!ov) return _reloadExpandOverlay();
    if ((ov.attackType || null) !== attacksState.type) setAttacksState({ type: ov.attackType || null });
};

// Attacks overlay invert match: with Not on, Enter turns the filter text into
// a "not <text>" term; terms add up (not a, not b, ...).
window.toggleExpandInvert = function() {
    const app = _getAlpineData();
    if (!app) return;
    const ov = app.expandOverlay;
    ov.invert = !ov.invert;
    // Typed text was a live search; it is not one in invert mode.
    if (ov.search) { ov.search = ''; triggerExpandSearch(); }
};

window.addExpandExcludeTerm = function() {
    const app = _getAlpineData();
    if (!app) return;
    const ov = app.expandOverlay;
    if (ov.endpoint !== 'attacks') return;
    const terms = (ov.search || '').split(',').map(s => s.trim().slice(0, 200)).filter(Boolean);
    // On the tab every Enter stacks a term, plain or "not"; elsewhere only Not stacks.
    if (ov.shared) {
        ov.search = '';
        return terms.forEach(t => attacksAddTerm(t, ov.invert));
    }
    if (!ov.invert) return;
    const exclude = [...new Set([...ov.excludes, ...terms])];
    ov.search = '';
    ov.excludes = exclude;
    _reloadExpandOverlay();
};

window.removeExcludeTerm = function(term) {
    const app = _getAlpineData();
    if (!app) return;
    const ov = app.expandOverlay;
    if (ov.show && !ov.shared) {
        ov.excludes = ov.excludes.filter(t => t !== term);
        return _reloadExpandOverlay();
    }
    setAttacksState({ exclude: attacksState.exclude.filter(t => t !== term) });
};

window.removeSearchTerm = function(term) {
    const app = _getAlpineData();
    if (!app) return;
    const ov = app.expandOverlay;
    if (ov.show && !ov.shared) {
        ov.search = '';
        const el = document.querySelector('.expand-overlay-search');
        if (el) el.value = '';
        return _reloadExpandOverlay();
    }
    setAttacksState({ search: attacksState.search.filter(t => t !== term) });
};

window.toggleExpandCategory = function(cat) {
    const app = _getAlpineData();
    if (!app) return;
    const cats = app.expandOverlay.categories;
    const idx = cats.indexOf(cat);
    if (idx >= 0) cats.splice(idx, 1);
    else cats.push(cat);
    _reloadExpandOverlay();
};

window.toggleExpandHoneypot = function() {
    const app = _getAlpineData();
    if (!app) return;
    app.expandOverlay.honeypotOnly = !app.expandOverlay.honeypotOnly;
    _reloadExpandOverlay();
};

window.toggleExpandMethod = function(method) {
    const app = _getAlpineData();
    if (!app) return;
    if (_attacksOverlay()) return setAttacksState({ method: attacksState.method === method ? '' : method });
    app.expandOverlay.method = (app.expandOverlay.method === method) ? '' : method;
    _reloadExpandOverlay();
};

window.clearExpandFilter = function(name) {
    const app = _getAlpineData();
    if (!app) return;
    const ov = app.expandOverlay;
    // Pills of the attacks table (inline or in the overlay) clear the shared state.
    const patch = { attackType: { type: null }, method: { method: '' }, search: { search: [] }, ipFilter: { ip: null } }[name];
    if (patch && (!ov.show || ov.shared)) {
        const el = document.querySelector('.expand-overlay-search');
        if (el && name === 'search') el.value = '';
        return setAttacksState(patch);
    }
    if (name === 'attackType') ov.attackType = '';
    else if (name === 'method') ov.method = '';
    else if (name === 'search') { ov.search = ''; const el = document.querySelector('.expand-overlay-search'); if (el) el.value = ''; }
    else if (name === 'ipFilter') ov.ipFilter = '';
    _reloadExpandOverlay();
};

function _loadExpandAttackTypes() {
    const dashboardPath = window.__DASHBOARD_PATH__ || '';
    fetch(`${dashboardPath}/htmx/attack-types-list`)
        .then(r => r.ok ? r.json() : { attack_types: [] })
        .then(data => {
            const app = _getAlpineData();
            if (!app) return;
            app.expandOverlay.attackTypes = Array.isArray(data.attack_types) ? data.attack_types : [];
        })
        .catch(() => {
            const app = _getAlpineData();
            if (app) app.expandOverlay.attackTypes = [];
        });
}

function _reloadExpandOverlay() {
    const app = _getAlpineData();
    if (!app) return;
    const ov = app.expandOverlay;
    const dashboardPath = window.__DASHBOARD_PATH__ || '';
    const container = document.getElementById('expand-overlay-table');
    if (!container) return;

    const params = new URLSearchParams({
        page: '1',
        page_size: String(ov.pageSize),
        search: ov.search || '',
    });

    // Contextual filters
    if (ov.endpoint === 'top-ips' && ov.categories.length > 0) {
        params.set('categories', ov.categories.join(','));
    }
    if (ov.endpoint === 'top-paths' && ov.honeypotOnly) {
        params.set('honeypot_only', '1');
    }
    if (ov.endpoint === 'attacks') {
        if (ov.shared) {
            for (const [k, v] of attacksParams()) params.set(k, v);
        } else {
            if (ov.method) params.set('method_filter', ov.method);
            if (ov.attackType) params.set('attack_type_filter', ov.attackType);
            if (ov.excludes.length) params.set('exclude', ov.excludes.join(','));
        }
        params.set('sort_by', 'timestamp');
        params.set('sort_order', 'desc');
    }

    const url = `${dashboardPath}/htmx/${ov.endpoint}?${params}`;

    let targetUrl = url;
    if (ov.endpoint === 'attention') {
        targetUrl = `${dashboardPath}/htmx/attention?full=1`;
    } else if (ov.endpoint === 'campaign') {
        const cv = ov.cluster ? `?cluster=${encodeURIComponent(ov.cluster)}` : '';
        targetUrl = `${dashboardPath}/htmx/cluster-events${cv}`;
    } else if (ov.endpoint === 'similar') {
        const sv = ov.cluster ? `?tlsh=${encodeURIComponent(ov.cluster)}` : '';
        targetUrl = `${dashboardPath}/htmx/similar-events${sv}`;
    } else if (ov.endpoint === 'artifact') {
        const artifactParams = new URLSearchParams({ kind: ov.artifactKind, value: ov.artifactValue });
        targetUrl = `${dashboardPath}/htmx/artifact-requests?${artifactParams}`;
    }

    container.innerHTML = '<div class="htmx-indicator">Loading...</div>';
    htmx.ajax('GET', targetUrl, { source: container, target: container, swap: 'innerHTML' });
}

// Escape HTML to prevent XSS when inserting into innerHTML
function escapeHtml(str) {
    // Quotes too: callers also build title="" and aria-label="" from the result.
    return String(str ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
}

// Icon set — inline Octicons on a 16 viewBox, sized and colored by CSS (.icon*).
// Same system the templates use; no icon webfont.
const KRAWL_ICONS = {
    alert: '<svg class="icon-lg" viewBox="0 0 16 16" aria-hidden="true"><path d="M6.457 1.047c.659-1.234 2.427-1.234 3.086 0l6.082 11.378A1.75 1.75 0 0 1 14.082 15H1.918a1.75 1.75 0 0 1-1.543-2.575Zm1.763.707a.25.25 0 0 0-.44 0L1.698 13.132a.25.25 0 0 0 .22.368h12.164a.25.25 0 0 0 .22-.368Zm.53 3.996v2.5a.75.75 0 0 1-1.5 0v-2.5a.75.75 0 0 1 1.5 0ZM9 11a1 1 0 1 1-2 0 1 1 0 0 1 2 0Z"/></svg>',
    check: '<svg class="icon-lg" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 16A8 8 0 1 1 8 0a8 8 0 0 1 0 16Zm3.78-9.72a.751.751 0 0 0-.018-1.042.751.751 0 0 0-1.042-.018L6.75 9.19 5.28 7.72a.751.751 0 0 0-1.042.018.751.751 0 0 0-.018 1.042l2 2a.75.75 0 0 0 1.06 0Z"/></svg>',
    error: '<svg class="icon-lg" viewBox="0 0 16 16" aria-hidden="true"><path d="M2.343 13.657A8 8 0 1 1 13.658 2.342 8 8 0 0 1 2.343 13.657ZM6.03 4.97a.751.751 0 0 0-1.042.018.751.751 0 0 0-.018 1.042L6.94 8 4.97 9.97a.749.749 0 0 0 .326 1.275.749.749 0 0 0 .734-.215L8 9.06l1.97 1.97a.749.749 0 0 0 1.275-.326.749.749 0 0 0-.215-.734L9.06 8l1.97-1.97a.749.749 0 0 0-.326-1.275.749.749 0 0 0-.734.215L8 6.94Z"/></svg>',
};

// Custom modal system (replaces native confirm/alert)
window.krawlModal = {
    _create(icon, iconClass, message, buttons) {
        return new Promise(resolve => {
            const overlay = document.createElement('div');
            overlay.className = 'krawl-modal-overlay';
            const opener = document.activeElement;
            overlay.innerHTML = `
                <div class="krawl-modal-box" role="alertdialog" aria-modal="true" aria-describedby="krawl-modal-message">
                    <div class="krawl-modal-icon ${iconClass}">
                        ${KRAWL_ICONS[icon]}
                    </div>
                    <div class="krawl-modal-message" id="krawl-modal-message">${message}</div>
                    <div class="krawl-modal-actions" id="krawl-modal-actions"></div>
                </div>`;
            const actions = overlay.querySelector('#krawl-modal-actions');
            // Escape and a click outside both mean "no"; focus goes back to
            // the control that opened the dialog.
            const close = (value) => {
                document.removeEventListener('keydown', onKey, true);
                overlay.remove();
                if (opener && typeof opener.focus === 'function') opener.focus();
                resolve(value);
            };
            const onKey = (e) => {
                if (e.key === 'Escape') { e.stopPropagation(); close(false); }
            };
            buttons.forEach(btn => {
                const el = document.createElement('button');
                el.type = 'button';
                el.className = `auth-modal-btn ${btn.cls}`;
                el.textContent = btn.label;
                el.onclick = () => close(btn.value);
                actions.appendChild(el);
            });
            overlay.addEventListener('click', e => {
                if (e.target === overlay) close(false);
            });
            document.addEventListener('keydown', onKey, true);
            document.body.appendChild(overlay);
            // Focus the safe choice: Enter on a confirm cancels unless the
            // user moves to the action on purpose.
            actions.firstElementChild?.focus();
        });
    },
    // `confirmLabel` names the action ("Add to banlist"), never a bare "Confirm".
    confirm(message, confirmLabel = 'Confirm') {
        return this._create('alert', 'krawl-modal-icon-warn', message, [
            { label: 'Cancel', cls: 'auth-modal-btn-cancel', value: false },
            { label: confirmLabel, cls: 'auth-modal-btn-submit', value: true },
        ]);
    },
    // Routine success: a short note that leaves the page usable, not a dialog.
    toast(message) {
        let region = document.getElementById('krawl-toasts');
        if (!region) {
            region = document.createElement('div');
            region.id = 'krawl-toasts';
            region.className = 'krawl-toasts';
            region.setAttribute('role', 'status');
            region.setAttribute('aria-live', 'polite');
            document.body.appendChild(region);
        }
        const note = document.createElement('div');
        note.className = 'krawl-toast';
        note.innerHTML = `${KRAWL_ICONS.check}<span>${message}</span>`;
        region.appendChild(note);
        setTimeout(() => note.remove(), 4000);
    },
    success(message) {
        return this._create('check', 'krawl-modal-icon-success', message, [
            { label: 'OK', cls: 'auth-modal-btn-submit', value: true },
        ]);
    },
    error(message) {
        return this._create('error', 'krawl-modal-icon-error', message, [
            { label: 'OK', cls: 'auth-modal-btn-cancel', value: true },
        ]);
    },
};

// Ban copy says what changes, not just "are you sure". The banlist is what
// exports and firewall webhooks read, so that is the consequence to name.
const BAN_ACTIONS = {
    ban: {
        ask: ip => `Add <strong>${ip}</strong> to the banlist?<br><span class="krawl-modal-note">Banlist exports and firewall webhooks will include it until you remove it.</span>`,
        button: 'Add to banlist',
        done: ip => `${ip} added to the banlist`,
    },
    unban: {
        ask: ip => `Remove <strong>${ip}</strong> from the banlist?<br><span class="krawl-modal-note">It keeps its category, but exports and firewall webhooks will leave it out.</span>`,
        button: 'Remove from banlist',
        done: ip => `${ip} removed from the banlist`,
    },
    reset: {
        ask: ip => `Return <strong>${ip}</strong> to automatic banning?<br><span class="krawl-modal-note">Its category will decide again whether it is on the banlist.</span>`,
        button: 'Return to automatic',
        done: ip => `${ip} is back to automatic banning`,
    },
};

// Reload the open IP Insight page so its ban/track state matches the server.
function refreshIpInsight(ip) {
    const data = getAlpineData('[x-data="dashboardApp()"]');
    if (!data || data.tab !== 'ip-insight' || data.insightIp !== ip) return;
    htmx.ajax('GET', `${window.__DASHBOARD_PATH__}/htmx/ip-insight/${encodeURIComponent(ip)}`, {
        source: '#ip-insight-htmx-container', target: '#ip-insight-htmx-container',
        swap: 'innerHTML'
    });
}

// Global ban action for IP insight page and banlist tables (auth-gated)
window.ipBanAction = async function(ip, action) {
    const data = getAlpineData('[x-data="dashboardApp()"]');
    if (!data || !data.authenticated) {
        if (data && typeof data.promptAuth === 'function') data.promptAuth();
        return;
    }
    const copy = BAN_ACTIONS[action];
    if (!copy) return;
    const safeIp = escapeHtml(ip);
    const confirmed = await krawlModal.confirm(copy.ask(safeIp), copy.button);
    if (!confirmed) return;
    try {
        const resp = await fetch(`${window.__DASHBOARD_PATH__}/api/ban-override`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({ ip, action }),
        });
        const result = await resp.json().catch(() => ({}));
        if (resp.ok) {
            krawlModal.toast(copy.done(safeIp));
            refreshIpInsight(ip);
            const overrides = document.getElementById('overrides-container');
            if (overrides) {
                htmx.ajax('GET', `${window.__DASHBOARD_PATH__}/htmx/ban/overrides?page=1`, {
                    source: '#overrides-container', target: '#overrides-container',
                    swap: 'innerHTML'
                });
            }
        } else {
            krawlModal.error(escapeHtml(result.error || `Could not update the banlist for ${ip}. Try again.`));
        }
    } catch {
        krawlModal.error('Krawl did not respond, so the banlist was not changed. Check the connection and try again.');
    }
};

// Global timeout exempt/reset action (auth-gated)
window.timeoutExemptAction = async function(ip, action) {
    const data = getAlpineData('[x-data="dashboardApp()"]');
    if (!data || !data.authenticated) {
        if (data && typeof data.promptAuth === 'function') data.promptAuth();
        return;
    }
    const safeIp = escapeHtml(ip);
    const label = action === 'exempt' ? 'exempt from timeout' : 're-enable timeout for';
    const confirmed = await krawlModal.confirm(`Are you sure you want to ${label} IP <strong>${safeIp}</strong>?`);
    if (!confirmed) return;
    try {
        const resp = await fetch(`${window.__DASHBOARD_PATH__}/api/timeout-exempt`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({ ip, action }),
        });
        const result = await resp.json().catch(() => ({}));
        if (resp.ok) {
            krawlModal.success(escapeHtml(result.message || `${action} successful for ${ip}`));
            // Refresh both tables so the IP moves between them
            const active = document.getElementById('timedout-active-container');
            if (active && typeof htmx !== 'undefined') {
                htmx.ajax('GET', `${window.__DASHBOARD_PATH__}/htmx/timedout/active?page=1`, {
                    source: '#timedout-active-container', target: '#timedout-active-container', swap: 'innerHTML'
                });
            }
            const exempt = document.getElementById('timeout-exempt-container');
            if (exempt && typeof htmx !== 'undefined') {
                htmx.ajax('GET', `${window.__DASHBOARD_PATH__}/htmx/timeout-exempt?page=1`, {
                    source: '#timeout-exempt-container', target: '#timeout-exempt-container', swap: 'innerHTML'
                });
            }
        } else {
            krawlModal.error(escapeHtml(result.error || `Failed to ${action} IP ${ip}`));
        }
    } catch {
        krawlModal.error('Request failed');
    }
};

// Live per-row countdown for the Timed Out IPs table.
let _timeoutCountdownTimer = null;

function _formatRemaining(secs) {
    if (secs <= 0) return 'Expired';
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = secs % 60;
    if (h > 0) return `${h}h ${String(m).padStart(2, '0')}m`;
    if (m > 0) return `${m}m ${String(s).padStart(2, '0')}s`;
    return `${s}s`;
}

function _tickTimeoutCountdowns() {
    const cells = document.querySelectorAll('.timeout-countdown');
    if (cells.length === 0) {
        if (_timeoutCountdownTimer) { clearInterval(_timeoutCountdownTimer); _timeoutCountdownTimer = null; }
        return;
    }
    cells.forEach((cell) => {
        let remaining = parseInt(cell.getAttribute('data-remaining'), 10);
        if (isNaN(remaining)) return;
        cell.textContent = _formatRemaining(remaining);
        if (remaining > 0) {
            cell.setAttribute('data-remaining', String(remaining - 1));
        }
    });
}

// Called from the table fragment after each HTMX swap, and on tab enter.
window.startTimeoutCountdowns = function() {
    _tickTimeoutCountdowns();  // paint immediately
    if (!_timeoutCountdownTimer) {
        _timeoutCountdownTimer = setInterval(_tickTimeoutCountdowns, 1000);
    }
};

// Global track action for IP insight page (auth-gated)
window.ipTrackAction = async function(ip, action) {
    const data = getAlpineData('[x-data="dashboardApp()"]');
    if (!data || !data.authenticated) {
        if (data && typeof data.promptAuth === 'function') data.promptAuth();
        return;
    }
    const safeIp = escapeHtml(ip);
    const tracking = action === 'track';
    // Tracking is harmless and reversible, so it skips the confirm step.
    if (!tracking) {
        const confirmed = await krawlModal.confirm(
            `Stop tracking <strong>${safeIp}</strong>?<br><span class="krawl-modal-note">It leaves the Tracked IPs list. Its history stays.</span>`,
            'Stop tracking');
        if (!confirmed) return;
    }
    try {
        const resp = await fetch(`${window.__DASHBOARD_PATH__}/api/track-ip`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify({ ip, action }),
        });
        const result = await resp.json().catch(() => ({}));
        if (resp.ok) {
            krawlModal.toast(tracking ? `Tracking ${safeIp}` : `Stopped tracking ${safeIp}`);
            refreshIpInsight(ip);
            // Refresh tracked IPs list if visible
            const container = document.getElementById('tracked-ips-container');
            if (container && typeof htmx !== 'undefined') {
                htmx.ajax('GET', `${window.__DASHBOARD_PATH__}/htmx/tracked-ips/list?page=1`, {
                    source: '#tracked-ips-container', target: '#tracked-ips-container',
                    swap: 'innerHTML'
                });
            }
        } else {
            krawlModal.error(escapeHtml(result.error || `Could not ${tracking ? 'track' : 'untrack'} ${ip}. Try again.`));
        }
    } catch {
        krawlModal.error('Krawl did not respond, so nothing changed. Check the connection and try again.');
    }
};

// Show/hide ban action buttons based on auth state
// Logged out, the actions stay visible but locked: pressing one asks for the
// password instead of hiding that banning and tracking exist at all.
function updateBanActionVisibility(authenticated) {
    document.querySelectorAll('.ip-ban-actions').forEach(el => {
        el.classList.toggle('is-locked', !authenticated);
    });
}
// Update visibility after HTMX swaps in new content
document.addEventListener('htmx:afterSwap', () => {
    const data = getAlpineData('[x-data="dashboardApp()"]');
    if (data) updateBanActionVisibility(data.authenticated);
});

// Download credentials as ZIP with usernames.txt and passwords.txt
window.downloadCredentials = function() {
    const dashboardPath = window.__DASHBOARD_PATH__ || '';
    window.open(dashboardPath + '/api/download-credentials', '_blank');
};

// Utility function for formatting timestamps (used by map popups)
/** Byte count as B / KB / MB — mirrors the format_size Jinja filter. */
function formatBytes(value) {
    if (value == null) return '';
    if (value < 1024) return `${value} B`;
    if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
    return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

function formatTimestamp(isoTimestamp) {
    if (!isoTimestamp) return 'N/A';
    try {
        const date = new Date(isoTimestamp);
        // Same shape as the format_ts Jinja filter: year first, 24h.
        const pad = n => String(n).padStart(2, '0');
        return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} `
            + `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
    } catch {
        return isoTimestamp;
    }
}

function addAdvancedHeader() {
    const container = document.getElementById('advanced-search-headers');
    if (!container || container.children.length >= 8) return;
    const row = container.firstElementChild.cloneNode(true);
    row.querySelectorAll('input').forEach(input => { input.value = ''; });
    container.appendChild(row);
    row.querySelector('input').focus();
}

function removeAdvancedHeader(button) {
    const container = document.getElementById('advanced-search-headers');
    if (!container) return;
    const row = button.closest('.advanced-search-header-row');
    if (container.children.length > 1) row.remove();
    else row.querySelectorAll('input').forEach(input => { input.value = ''; });
}

function resetAdvancedSearch() {
    const container = document.getElementById('advanced-search-headers');
    if (container) while (container.children.length > 1) container.lastElementChild.remove();
    const results = document.getElementById('advanced-search-results');
    if (results) results.innerHTML = `<div class="advanced-search-empty" role="status"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10.5 3a7.5 7.5 0 1 0 4.64 13.39l4.24 4.23 1.41-1.41-4.24-4.24A7.5 7.5 0 0 0 10.5 3Zm0 2a5.5 5.5 0 1 1 0 11 5.5 5.5 0 0 1 0-11Z"/></svg><p>Start with a path, host, IP, header, or raw text to find requests.</p></div>`;
}

// Summary tiles count up to their value once, when the dashboard opens.
// The server already rendered the real figures, so a failed script or
// reduced motion simply shows them as they are.
document.addEventListener('DOMContentLoaded', () => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const tiles = [...document.querySelectorAll('.tile-value:not([data-static])')];
    const targets = tiles.map(el => ({ el, text: el.textContent.trim(), n: parseInt(el.textContent.replace(/\D/g, ''), 10) }))
        .filter(t => Number.isFinite(t.n) && t.n > 0);
    if (!targets.length) return;
    const group = n => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, '.');
    const DURATION = 600;
    const start = performance.now();
    const ease = t => 1 - Math.pow(2, -10 * t); // fast start, soft landing
    const frame = (now) => {
        const p = Math.min(1, (now - start) / DURATION);
        targets.forEach(t => { t.el.textContent = p < 1 ? group(Math.round(t.n * ease(p))) : t.text; });
        if (p < 1) requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
});
