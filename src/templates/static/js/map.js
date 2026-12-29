// IP Map Visualization
// Extracted from dashboard_template.py (lines ~2978-3348)

let attackerMap = null;
let allIps = [];
let mapMarkers = [];       // all marker objects, each tagged with .options.category
let clusterGroup = null;   // single shared MarkerClusterGroup
let hiddenCategories = new Set();
let mapResizeObserver = null;
let mapResizeFrame = null;
let mapInitializationPromise = null;
let mapDataLoaded = false;
let liveModeEnabled = false;
let livePollTimer = null;
let liveRequestController = null;
let liveRequestGeneration = 0;
let liveAttackLayer = null;
let liveReadoutTimer = null;
let liveLastAttackLabel = null;
let mapExpanded = false;
let mapPreviousBodyOverflow = '';
const liveAttackSignatures = new Map();

const LIVE_POLL_INTERVAL_MS = 2500;
const LIVE_ATTACK_LIMIT = 100;
const LIVE_PULSE_LIFETIME_MS = 6500;

const categoryColors = { ...krawlCategoryColors(), unknown: krawlToken('--text-dim') };

// Build a conic-gradient pie icon showing the category mix inside a cluster
function createClusterIcon(cluster) {
    const children = cluster.getAllChildMarkers();
    const counts = {};
    children.forEach(m => {
        const cat = m.options.category || 'unknown';
        counts[cat] = (counts[cat] || 0) + 1;
    });

    const total = children.length;
    const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    let gradientStops = [];
    let cumulative = 0;
    sorted.forEach(([cat, count]) => {
        const start = (cumulative / total) * 360;
        cumulative += count;
        const end = (cumulative / total) * 360;
        const color = categoryColors[cat] || krawlToken('--text-dim');
        gradientStops.push(`${color} ${start.toFixed(1)}deg ${end.toFixed(1)}deg`);
    });

    const size = Math.max(20, Math.min(44, 20 + Math.log2(total) * 4));
    const centerSize = size - 8;
    const centerOffset = 4;
    const ringWidth = 4;
    const radius = (size / 2) - (ringWidth / 2);
    const cx = size / 2;
    const cy = size / 2;
    const gapDeg = 8;

    // Build SVG arc segments with gaps - glow layer first, then sharp layer
    let glowSegments = '';
    let segments = '';
    let currentAngle = -90;
    sorted.forEach(([cat, count], idx) => {
        const sliceDeg = (count / total) * 360;
        if (sliceDeg < gapDeg) return;
        const startAngle = currentAngle + (gapDeg / 2);
        const endAngle = currentAngle + sliceDeg - (gapDeg / 2);
        const startRad = (startAngle * Math.PI) / 180;
        const endRad = (endAngle * Math.PI) / 180;
        const x1 = cx + radius * Math.cos(startRad);
        const y1 = cy + radius * Math.sin(startRad);
        const x2 = cx + radius * Math.cos(endRad);
        const y2 = cy + radius * Math.sin(endRad);
        const largeArc = (endAngle - startAngle) > 180 ? 1 : 0;
        const color = categoryColors[cat] || krawlToken('--text-dim');
        // Glow layer - subtle
        glowSegments += `<path d="M ${x1} ${y1} A ${radius} ${radius} 0 ${largeArc} 1 ${x2} ${y2}" fill="none" stroke="${color}" stroke-width="${ringWidth + 4}" stroke-linecap="round" opacity="0.35" filter="url(#glow)"/>`;
        // Sharp layer
        segments += `<path d="M ${x1} ${y1} A ${radius} ${radius} 0 ${largeArc} 1 ${x2} ${y2}" fill="none" stroke="${color}" stroke-width="${ringWidth}" stroke-linecap="round"/>`;
        currentAngle += sliceDeg;
    });

    return L.divIcon({
        html: `<div style="position:relative;width:${size}px;height:${size}px;">` +
            `<svg width="${size}" height="${size}" style="position:absolute;top:0;left:0;overflow:visible;">` +
            `<defs><filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="2" result="blur"/></filter></defs>` +
            `${glowSegments}${segments}</svg>` +
            `<div style="position:absolute;top:${centerOffset}px;left:${centerOffset}px;width:${centerSize}px;height:${centerSize}px;border-radius:50%;background:var(--bg);display:flex;align-items:center;justify-content:center;color:var(--text-strong);font-family:var(--font-mono);font-size:${Math.max(9, centerSize * 0.38)}px;font-weight:600;">${total}</div>` +
            `</div>`,
        className: 'ip-cluster-icon',
        iconSize: L.point(size, size)
    });
}

// City coordinates database (major cities worldwide)
const cityCoordinates = {
    // United States
    'New York': [40.7128, -74.0060], 'Los Angeles': [34.0522, -118.2437],
    'San Francisco': [37.7749, -122.4194], 'Chicago': [41.8781, -87.6298],
    'Seattle': [47.6062, -122.3321], 'Miami': [25.7617, -80.1918],
    'Boston': [42.3601, -71.0589], 'Atlanta': [33.7490, -84.3880],
    'Dallas': [32.7767, -96.7970], 'Houston': [29.7604, -95.3698],
    'Denver': [39.7392, -104.9903], 'Phoenix': [33.4484, -112.0740],
    // Europe
    'London': [51.5074, -0.1278], 'Paris': [48.8566, 2.3522],
    'Berlin': [52.5200, 13.4050], 'Amsterdam': [52.3676, 4.9041],
    'Moscow': [55.7558, 37.6173], 'Rome': [41.9028, 12.4964],
    'Madrid': [40.4168, -3.7038], 'Barcelona': [41.3874, 2.1686],
    'Milan': [45.4642, 9.1900], 'Vienna': [48.2082, 16.3738],
    'Stockholm': [59.3293, 18.0686], 'Oslo': [59.9139, 10.7522],
    'Copenhagen': [55.6761, 12.5683], 'Warsaw': [52.2297, 21.0122],
    'Prague': [50.0755, 14.4378], 'Budapest': [47.4979, 19.0402],
    'Athens': [37.9838, 23.7275], 'Lisbon': [38.7223, -9.1393],
    'Brussels': [50.8503, 4.3517], 'Dublin': [53.3498, -6.2603],
    'Zurich': [47.3769, 8.5417], 'Geneva': [46.2044, 6.1432],
    'Helsinki': [60.1699, 24.9384], 'Bucharest': [44.4268, 26.1025],
    'Saint Petersburg': [59.9343, 30.3351], 'Manchester': [53.4808, -2.2426],
    'Roubaix': [50.6942, 3.1746], 'Frankfurt': [50.1109, 8.6821],
    'Munich': [48.1351, 11.5820], 'Hamburg': [53.5511, 9.9937],
    // Asia
    'Tokyo': [35.6762, 139.6503], 'Beijing': [39.9042, 116.4074],
    'Shanghai': [31.2304, 121.4737], 'Singapore': [1.3521, 103.8198],
    'Mumbai': [19.0760, 72.8777], 'Delhi': [28.7041, 77.1025],
    'Bangalore': [12.9716, 77.5946], 'Seoul': [37.5665, 126.9780],
    'Hong Kong': [22.3193, 114.1694], 'Bangkok': [13.7563, 100.5018],
    'Jakarta': [6.2088, 106.8456], 'Manila': [14.5995, 120.9842],
    'Hanoi': [21.0285, 105.8542], 'Ho Chi Minh City': [10.8231, 106.6297],
    'Taipei': [25.0330, 121.5654], 'Kuala Lumpur': [3.1390, 101.6869],
    'Karachi': [24.8607, 67.0011], 'Islamabad': [33.6844, 73.0479],
    'Dhaka': [23.8103, 90.4125], 'Colombo': [6.9271, 79.8612],
    // South America
    'São Paulo': [-23.5505, -46.6333], 'Rio de Janeiro': [-22.9068, -43.1729],
    'Buenos Aires': [-34.6037, -58.3816], 'Bogotá': [4.7110, -74.0721],
    'Lima': [-12.0464, -77.0428], 'Santiago': [-33.4489, -70.6693],
    // Middle East & Africa
    'Cairo': [30.0444, 31.2357], 'Dubai': [25.2048, 55.2708],
    'Istanbul': [41.0082, 28.9784], 'Tel Aviv': [32.0853, 34.7818],
    'Johannesburg': [26.2041, 28.0473], 'Lagos': [6.5244, 3.3792],
    'Nairobi': [-1.2921, 36.8219], 'Cape Town': [-33.9249, 18.4241],
    // Australia & Oceania
    'Sydney': [-33.8688, 151.2093], 'Melbourne': [-37.8136, 144.9631],
    'Brisbane': [-27.4698, 153.0251], 'Perth': [-31.9505, 115.8605],
    'Auckland': [-36.8485, 174.7633],
    // Additional cities
    'Unknown': null
};

// Country center coordinates (fallback when city not found)
const countryCoordinates = {
    'US': [37.1, -95.7], 'GB': [55.4, -3.4], 'CN': [35.9, 104.1], 'RU': [61.5, 105.3],
    'JP': [36.2, 138.3], 'DE': [51.2, 10.5], 'FR': [46.6, 2.2], 'IN': [20.6, 78.96],
    'BR': [-14.2, -51.9], 'CA': [56.1, -106.3], 'AU': [-25.3, 133.8], 'MX': [23.6, -102.6],
    'ZA': [-30.6, 22.9], 'KR': [35.9, 127.8], 'IT': [41.9, 12.6], 'ES': [40.5, -3.7],
    'NL': [52.1, 5.3], 'SE': [60.1, 18.6], 'CH': [46.8, 8.2], 'PL': [51.9, 19.1],
    'SG': [1.4, 103.8], 'HK': [22.4, 114.1], 'TW': [23.7, 120.96], 'TH': [15.9, 100.9],
    'VN': [14.1, 108.8], 'ID': [-0.8, 113.2], 'PH': [12.9, 121.8], 'MY': [4.2, 101.7],
    'PK': [30.4, 69.2], 'BD': [23.7, 90.4], 'NG': [9.1, 8.7], 'EG': [26.8, 30.8],
    'TR': [38.9, 35.2], 'IR': [32.4, 53.7], 'AE': [23.4, 53.8], 'KZ': [48.0, 66.9],
    'UA': [48.4, 31.2], 'BG': [42.7, 25.5], 'RO': [45.9, 24.97], 'CZ': [49.8, 15.5],
    'HU': [47.2, 19.5], 'AT': [47.5, 14.6], 'BE': [50.5, 4.5], 'DK': [56.3, 9.5],
    'FI': [61.9, 25.8], 'NO': [60.5, 8.5], 'GR': [39.1, 21.8], 'PT': [39.4, -8.2],
    'AR': [-38.4161, -63.6167], 'CO': [4.5709, -74.2973], 'CL': [-35.6751, -71.5430],
    'PE': [-9.1900, -75.0152], 'VE': [6.4238, -66.5897], 'LS': [40.0, -100.0]
};

// Helper function to get coordinates for an IP
function getIPCoordinates(ip) {
    if (ip.latitude != null && ip.longitude != null) {
        return [ip.latitude, ip.longitude];
    }
    if (ip.city && cityCoordinates[ip.city]) {
        return cityCoordinates[ip.city];
    }
    if (ip.country_code && countryCoordinates[ip.country_code]) {
        return countryCoordinates[ip.country_code];
    }
    return null;
}

function _setLiveStatus(message) {
    const status = document.getElementById('map-live-status');
    if (status) status.textContent = message;
}

function _setLiveToggleState(enabled, busy = false) {
    document.querySelectorAll('.dashboard-live-toggle').forEach(toggle => {
        toggle.setAttribute('aria-checked', enabled ? 'true' : 'false');
        toggle.disabled = busy;
    });
    // The Overview tab shows a live dot on Overview while the feed is running.
    document.documentElement.classList.toggle('is-live', enabled);
}

function _liveAttackSignature(attack) {
    return `${attack.last_seen || ''}|${attack.total_requests || 0}|${attack.latitude}|${attack.longitude}`;
}

function _liveAttackLocation(attack) {
    if (attack.city && attack.country_code) return `${attack.city}, ${attack.country_code}`;
    if (attack.city) return attack.city;
    if (attack.country_code) return attack.country_code;
    return `${Number(attack.latitude).toFixed(2)}, ${Number(attack.longitude).toFixed(2)}`;
}

function _showLiveReadout(attack) {
    const readout = document.getElementById('map-live-readout');
    const ip = document.getElementById('map-live-readout-ip');
    const location = document.getElementById('map-live-readout-location');
    if (!readout || !ip || !location) return;

    // These values ultimately come from remote traffic and GeoIP providers;
    // use textContent so the live presentation never becomes an HTML sink.
    ip.textContent = attack.ip;
    location.textContent = _liveAttackLocation(attack);
    readout.dataset.ip = attack.ip;
    readout.setAttribute('aria-label', `Inspect incoming attack from ${attack.ip}, ${location.textContent}`);
    readout.hidden = false;
    if (liveReadoutTimer) clearTimeout(liveReadoutTimer);
    liveReadoutTimer = setTimeout(() => {
        readout.hidden = true;
        liveReadoutTimer = null;
    }, LIVE_PULSE_LIFETIME_MS);
}

function openLiveAttackInsight() {
    const readout = document.getElementById('map-live-readout');
    const ip = readout && readout.dataset.ip;
    if (!ip || typeof window.openIpInsight !== 'function') return;
    if (mapExpanded) toggleMapExpanded(false);
    window.openIpInsight(ip);
}

function _suspiciousLogIds(root) {
    if (!root) return new Set();
    return new Set(
        Array.from(root.querySelectorAll('[data-log-id]'))
            .map(row => row.dataset.logId)
            .filter(Boolean)
    );
}

function _animateNewSuspiciousRows(root, previousIds) {
    if (!root) return;
    const rows = Array.from(root.querySelectorAll('[data-log-id]'))
        .filter(row => row.dataset.logId && !previousIds.has(row.dataset.logId));

    // Newest rows are first. A small capped stagger makes a burst readable
    // without turning a busy attack feed into a long animation queue.
    rows.forEach((row, index) => {
        row.style.setProperty('--arrival-index', String(Math.min(index, 6)));
        row.classList.add('is-live-arrival');
    });
}

function _scheduleSuspiciousArrival(root, previousIds) {
    // Let the freshly swapped table paint once before applying the class.
    // This avoids the animation being coalesced with the HTMX DOM update,
    // especially in the expanded overlay where a larger table takes longer
    // to lay out.
    requestAnimationFrame(() => {
        requestAnimationFrame(() => _animateNewSuspiciousRows(root, previousIds));
    });
}

async function _refreshLiveSuspicious(highlightNew = true) {
    const target = document.getElementById('recent-suspicious-body');
    if (!target) return;
    const previousIds = _suspiciousLogIds(target);
    const DASHBOARD_PATH = window.__DASHBOARD_PATH__ || '';
    const response = await fetch(`${DASHBOARD_PATH}/htmx/suspicious?page=1&page_size=10&live=1`, {
        cache: 'no-store',
        headers: { 'Cache-Control': 'no-cache', 'Pragma': 'no-cache' }
    });
    if (!response.ok) throw new Error('Suspicious activity feed unavailable');
    const html = await response.text();
    const parsed = new DOMParser().parseFromString(html, 'text/html');
    const fragmentMarker = parsed.querySelector('[data-suspicious-fragment="true"]');
    const sourceBody = parsed.querySelector('table tbody');
    // Never swap arbitrary HTML into the table. This specifically protects
    // the dashboard if a bad/missing route falls through to a deception page.
    if (!fragmentMarker || !sourceBody) {
        throw new Error('Invalid suspicious activity response');
    }
    const rowsHtml = sourceBody.innerHTML;
    if (typeof htmx !== 'undefined' && typeof htmx.swap === 'function') {
        htmx.swap(target, rowsHtml, { swapStyle: 'innerHTML' });
    } else {
        target.innerHTML = rowsHtml;
    }
    if (highlightNew) {
        _scheduleSuspiciousArrival(target, previousIds);
    }

    const app = typeof _getAlpineData === 'function' ? _getAlpineData() : null;
    const overlayTarget = document.getElementById('expand-overlay-table');
    if (app && overlayTarget && app.expandOverlay.show && app.expandOverlay.endpoint === 'suspicious') {
        const overlayPreviousIds = _suspiciousLogIds(overlayTarget);
        const params = new URLSearchParams({
            page: '1',
            page_size: String(app.expandOverlay.pageSize || 25),
            search: app.expandOverlay.search || '',
            live: '1'
        });
        const overlayResponse = await fetch(`${DASHBOARD_PATH}/htmx/suspicious?${params}`, {
            cache: 'no-store',
            headers: { 'Cache-Control': 'no-cache', 'Pragma': 'no-cache' }
        });
        if (!overlayResponse.ok) throw new Error('Expanded suspicious activity feed unavailable');
        const overlayHtml = await overlayResponse.text();
        const overlayParsed = new DOMParser().parseFromString(overlayHtml, 'text/html');
        if (!overlayParsed.querySelector('[data-suspicious-fragment="true"]') ||
            !overlayParsed.querySelector('table tbody')) {
            throw new Error('Invalid expanded suspicious activity response');
        }
        if (typeof htmx !== 'undefined' && typeof htmx.swap === 'function') {
            htmx.swap(overlayTarget, overlayHtml, { swapStyle: 'innerHTML' });
        } else {
            overlayTarget.innerHTML = overlayHtml;
        }
        if (highlightNew) {
            _scheduleSuspiciousArrival(overlayTarget, overlayPreviousIds);
        }
    }
}

function toggleMapExpanded(force) {
    const panel = document.getElementById('ip-origins-panel');
    const toggle = document.getElementById('map-expand-toggle');
    if (!panel) return;
    const next = typeof force === 'boolean' ? force : !mapExpanded;
    if (next === mapExpanded) return;
    mapExpanded = next;
    panel.classList.toggle('is-expanded', next);
    if (toggle) {
        toggle.setAttribute('aria-pressed', next ? 'true' : 'false');
        toggle.setAttribute('aria-label', next ? 'Close expanded IP Origins Map' : 'Expand IP Origins Map');
        toggle.title = next ? 'Close expanded map' : 'Expand map';
    }
    if (next) {
        mapPreviousBodyOverflow = document.body.style.overflow;
        document.body.style.overflow = 'hidden';
    } else {
        document.body.style.overflow = mapPreviousBodyOverflow;
    }
    refreshAttackerMapLayout(false);
}

document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && mapExpanded) toggleMapExpanded(false);
});

function _renderLiveAttack(attack) {
    if (!attackerMap || !liveAttackLayer || !liveModeEnabled) return;
    const coords = [Number(attack.latitude), Number(attack.longitude)];
    if (!Number.isFinite(coords[0]) || !Number.isFinite(coords[1])) return;

    const marker = L.marker(coords, {
        interactive: false,
        keyboard: false,
        zIndexOffset: 1000,
        icon: L.divIcon({
            html: '<div class="map-live-event" aria-hidden="true"></div>',
            className: 'map-live-event-icon',
            iconSize: [18, 18],
            iconAnchor: [9, 9]
        })
    });
    liveAttackLayer.addLayer(marker);
    _showLiveReadout(attack);
    liveLastAttackLabel = formatTimestamp(attack.last_seen);
    _setLiveStatus(`Live · last attack ${liveLastAttackLabel}`);
    setTimeout(() => {
        if (liveAttackLayer) liveAttackLayer.removeLayer(marker);
    }, LIVE_PULSE_LIFETIME_MS);
}

async function _fetchLiveAttacks() {
    if (liveRequestController) liveRequestController.abort();
    liveRequestController = new AbortController();
    const DASHBOARD_PATH = window.__DASHBOARD_PATH__ || '';
    const response = await fetch(
        `${DASHBOARD_PATH}/api/live-attacks?limit=${LIVE_ATTACK_LIMIT}`,
        {
            cache: 'no-store',
            headers: { 'Cache-Control': 'no-cache', 'Pragma': 'no-cache' },
            signal: liveRequestController.signal
        }
    );
    if (!response.ok) throw new Error('Live feed unavailable');
    const data = await response.json();
    return data.attacks || [];
}

function _scheduleLivePoll(generation, delay = LIVE_POLL_INTERVAL_MS) {
    if (livePollTimer) clearTimeout(livePollTimer);
    if (!liveModeEnabled || generation !== liveRequestGeneration) return;
    livePollTimer = setTimeout(() => _pollLiveAttacks(generation), delay);
}

async function _pollLiveAttacks(generation) {
    if (!liveModeEnabled || generation !== liveRequestGeneration) return;
    const suspiciousRefresh = _refreshLiveSuspicious(true).catch(err => {
        console.error('Error refreshing live suspicious activity:', err);
    });
    try {
        const attacks = await _fetchLiveAttacks();
        if (!liveModeEnabled || generation !== liveRequestGeneration) return;

        const changed = [];
        const currentIps = new Set();
        attacks.forEach(attack => {
            currentIps.add(attack.ip);
            const signature = _liveAttackSignature(attack);
            if (liveAttackSignatures.get(attack.ip) !== signature) changed.push(attack);
            liveAttackSignatures.set(attack.ip, signature);
        });
        // Bound client memory to the same small rolling window as the API.
        // An IP that later re-enters the window necessarily has new activity.
        liveAttackSignatures.forEach((_signature, ip) => {
            if (!currentIps.has(ip)) liveAttackSignatures.delete(ip);
        });

        // The endpoint is newest-first. Play a bounded batch oldest-first so
        // simultaneous activity reads as a sequence rather than one bright blob.
        changed.slice(0, 12).reverse().forEach((attack, index) => {
            setTimeout(() => _renderLiveAttack(attack), index * 140);
        });
        if (changed.length === 0) {
            _setLiveStatus(liveLastAttackLabel
                ? `Live · last attack ${liveLastAttackLabel}`
                : 'Live · waiting for a geolocated attack');
        }
    } catch (err) {
        if (err.name !== 'AbortError' && liveModeEnabled) {
            console.error('Error polling live map attacks:', err);
            _setLiveStatus('Live · reconnecting…');
        }
    } finally {
        await suspiciousRefresh;
        _scheduleLivePoll(generation);
    }
}

async function toggleMapLiveMode() {
    if (liveModeEnabled) {
        liveModeEnabled = false;
        liveRequestGeneration++;
        if (livePollTimer) clearTimeout(livePollTimer);
        livePollTimer = null;
        if (liveRequestController) liveRequestController.abort();
        liveRequestController = null;
        if (liveAttackLayer) liveAttackLayer.clearLayers();
        liveLastAttackLabel = null;
        const readout = document.getElementById('map-live-readout');
        if (readout) readout.hidden = true;
        _setLiveToggleState(false);
        _setLiveStatus('Live mode is off');
        return;
    }

    _setLiveToggleState(false, true);
    _setLiveStatus('Connecting to live attacks…');
    const initialized = attackerMap || await initializeAttackerMap();
    if (!initialized) {
        _setLiveToggleState(false);
        _setLiveStatus('Open the overview to start live mode');
        return;
    }

    const generation = ++liveRequestGeneration;
    try {
        // Establish a baseline without replaying historical attacks. An IP
        // absent here because GeoIP is pending will still pulse once enriched.
        const attacks = await _fetchLiveAttacks();
        await _refreshLiveSuspicious(false);
        if (generation !== liveRequestGeneration) return;
        liveAttackSignatures.clear();
        liveLastAttackLabel = null;
        attacks.forEach(attack => {
            liveAttackSignatures.set(attack.ip, _liveAttackSignature(attack));
        });
        liveModeEnabled = true;
        _setLiveToggleState(true);
        _setLiveStatus('Live · waiting for a geolocated attack');
        _scheduleLivePoll(generation, 0);
    } catch (err) {
        if (err.name !== 'AbortError') console.error('Error starting live map:', err);
        _setLiveToggleState(false);
        _setLiveStatus('Live mode could not connect');
    }
}

// Shared coordinate-dedup state (reset per full build)
let _usedCoordinates = {};

function _getUniqueCoordinates(baseCoords) {
    const key = `${baseCoords[0].toFixed(4)},${baseCoords[1].toFixed(4)}`;
    _usedCoordinates[key] = (_usedCoordinates[key] || 0) + 1;
    if (_usedCoordinates[key] === 1) return baseCoords;
    const angle = (_usedCoordinates[key] * 137.5) % 360;
    const distance = 0.05 * Math.sqrt(_usedCoordinates[key]);
    return [
        baseCoords[0] + distance * Math.cos(angle * Math.PI / 180),
        baseCoords[1] + distance * Math.sin(angle * Math.PI / 180)
    ];
}

/**
 * Create a single Leaflet marker for an IP object.
 * @param {boolean} animate - add pop-in CSS class
 */
function _createIpMarker(ip, animate) {
    const baseCoords = getIPCoordinates(ip);
    if (!baseCoords) return null;
    const category = ip.category.toLowerCase();
    if (!categoryColors[category]) return null;

    const coords = _getUniqueCoordinates(baseCoords);
    const requestsForScale = Math.min(ip.total_requests, 10000);
    const sizeRatio = Math.pow(requestsForScale / 10000, 0.5);
    const markerSize = Math.max(10, Math.min(30, 10 + (sizeRatio * 20)));

    const popClass = animate ? ' marker-pop-in' : '';
    const html = `<div class="ip-marker marker-${category}${popClass}" style="width:${markerSize}px;height:${markerSize}px;font-size:${markerSize * 0.5}px;">\u25CF</div>`;

    const marker = L.marker(coords, {
        icon: L.divIcon({
            html: html,
            iconSize: [markerSize, markerSize],
            className: `ip-custom-marker category-${category}`
        }),
        category: category
    });

    const DASHBOARD_PATH = window.__DASHBOARD_PATH__ || '';
    const categoryColor = categoryColors[category] || krawlToken('--text-dim');
    const categoryLabels = { attacker: 'Attacker', bad_crawler: 'Bad Crawler', good_crawler: 'Good Crawler', regular_user: 'Regular User', unknown: 'Unknown' };

    marker.bindPopup('', { maxWidth: 550, className: 'ip-detail-popup' });

    const safeIp = escapeHtml(ip.ip);

    marker.on('click', async function() {
        const loadingPopup = `
            <div style="padding: 12px; min-width: 280px; max-width: 320px;">
                <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px;">
                    <strong style="color: var(--accent); font-size: 14px;">${safeIp}</strong>
                    <span style="background: ${categoryColor}1a; color: ${categoryColor}; padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: 600;">${categoryLabels[category]}</span>
                </div>
                <div style="text-align: center; padding: 20px; color: var(--text-dim);"><div style="font-size: 12px;">Loading details...</div></div>
            </div>`;
        marker.setPopupContent(loadingPopup);
        marker.openPopup();

        try {
            const response = await fetch(`${DASHBOARD_PATH}/api/ip-stats/${encodeURIComponent(ip.ip)}`);
            if (!response.ok) throw new Error('Failed to fetch IP stats');
            const stats = await response.json();

            let popupContent = `
                <div style="padding: 12px; min-width: 200px;">
                    <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 4px;">
                        <strong style="color: var(--accent); font-size: 14px;">${safeIp}</strong>
                        <button data-ip="${safeIp}" onclick="window.openIpInsight(this.dataset.ip)" class="inspect-btn" style="display: inline-flex; align-items: center; padding: 4px; background: none; color: var(--text-dim); border: none; cursor: pointer; border-radius: 4px;" title="Inspect IP">
                            <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 16 16" fill="currentColor"><path d="M10.68 11.74a6 6 0 0 1-7.922-8.982 6 6 0 0 1 8.982 7.922l3.04 3.04a.749.749 0 0 1-.326 1.275.749.749 0 0 1-.734-.215ZM11.5 7a4.499 4.499 0 1 0-8.997 0A4.499 4.499 0 0 0 11.5 7Z"/></svg>
                        </button>
                    </div>
                    <div style="margin-bottom: 8px;">
                        <span style="background: ${categoryColor}1a; color: ${categoryColor}; padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: 600;">${categoryLabels[category]}</span>
                    </div>
                    <span style="color: var(--text-dim); font-size: 12px;">${escapeHtml(ip.city ? (ip.country_code ? `${ip.city}, ${ip.country_code}` : ip.city) : (ip.country_code || 'Unknown'))}</span><br/>
                    <div style="margin-top: 8px; border-top: 1px solid var(--line); padding-top: 8px;">
                        <div style="margin-bottom: 4px;"><span style="color: var(--text-dim);">Requests:</span> <span style="color: ${categoryColor}; font-weight: bold;">${ip.total_requests}</span></div>
                        <div style="margin-bottom: 4px;"><span style="color: var(--text-dim);">First Seen:</span> <span style="color: var(--text); font-size: 11px;">${formatTimestamp(ip.first_seen)}</span></div>
                        <div style="margin-bottom: 4px;"><span style="color: var(--text-dim);">Last Seen:</span> <span style="color: var(--text); font-size: 11px;">${formatTimestamp(ip.last_seen)}</span></div>
                    </div>`;

            if (stats.category_scores && Object.keys(stats.category_scores).length > 0) {
                popupContent += `<div style="margin-top: 12px; border-top: 1px solid var(--line); padding-top: 12px;">${generateMapPanelRadarChart(stats.category_scores)}</div>`;
            }
            popupContent += '</div>';
            marker.setPopupContent(popupContent);
        } catch (err) {
            console.error('Error fetching IP stats:', err);
            marker.setPopupContent(`
                <div style="padding: 12px; min-width: 200px;">
                    <strong style="color: var(--accent);">${safeIp}</strong>
                    <div class="text-danger fs-2xs" style="margin-top:var(--s2)">Failed to load details: ${err.message}</div>
                </div>`);
        }
    });

    return marker;
}

/**
 * Fetch IPs and stream batches to the map (with pop animation) when loading "all".
 * For fixed limits, fetches once and builds all markers at once.
 */
function _getMapSortBy() {
    const activeBtn = document.querySelector('#map-sort-selector .map-limit-btn.active');
    return activeBtn ? activeBtn.dataset.sort : 'last_seen';
}

async function fetchAndBuildMap(limit, sortBy) {
    const DASHBOARD_PATH = window.__DASHBOARD_PATH__ || '';
    const headers = { 'Cache-Control': 'no-cache', 'Pragma': 'no-cache' };
    sortBy = sortBy || _getMapSortBy();

    // Reset state
    if (clusterGroup) {
        attackerMap.removeLayer(clusterGroup);
        clusterGroup.clearLayers();
    }
    mapMarkers = [];
    _usedCoordinates = {};
    allIps = [];

    clusterGroup = L.markerClusterGroup({
        maxClusterRadius: 35,
        spiderfyOnMaxZoom: true,
        showCoverageOnHover: false,
        zoomToBoundsOnClick: true,
        disableClusteringAtZoom: 8,
        iconCreateFunction: createClusterIcon,
        animateAddingMarkers: true,
    });
    attackerMap.addLayer(clusterGroup);

    const pageSize = 5000;
    const maxIps = limit === 'all' ? Infinity : parseInt(limit, 10);
    // Cursor paging over geolocated IPs only: the rest cannot be plotted.
    let cursor = '';

    while (true) {
        const fetchSize = Math.min(pageSize, maxIps - allIps.length);
        if (fetchSize <= 0) break;

        const after = cursor ? `&cursor=${encodeURIComponent(cursor)}` : '';
        const response = await fetch(
            `${DASHBOARD_PATH}/api/all-ips?page_size=${fetchSize}&sort_by=${sortBy}&sort_order=desc&geolocated=1${after}`,
            { cache: 'no-store', headers }
        );
        if (!response.ok) throw new Error('Failed to fetch IPs');
        const data = await response.json();
        const batch = data.ips || [];
        allIps = allIps.concat(batch);

        // Build markers for this batch with pop animation
        const batchMarkers = [];
        batch.forEach(ip => {
            // Coordinates are authoritative. A geolocated record can still be
            // plotted when its provider did not return a country code.
            if (!ip.category) return;
            const marker = _createIpMarker(ip, true);
            if (marker) {
                mapMarkers.push(marker);
                batchMarkers.push(marker);
            }
        });

        // Add batch to cluster group (triggers pop-in)
        if (batchMarkers.length > 0) {
            const visible = batchMarkers.filter(m => !hiddenCategories.has(m.options.category));
            clusterGroup.addLayers(visible);
        }

        // Update overlay counter
        const overlay = document.getElementById('map-loading-overlay');
        if (overlay) overlay.textContent = `Loading IPs... ${allIps.length} loaded`;

        if (batch.length < fetchSize || !data.next_cursor) break;
        cursor = data.next_cursor;

        // Small delay to let the browser paint the batch
        await new Promise(r => setTimeout(r, 80));
    }

    _setMapStatus(mapMarkers.length === 0 ? 'No IP location data available' : '');
    await refreshAttackerMapLayout(true);
}

// Legacy wrapper kept for filter rebuilds
function buildMapMarkers(ips) {
    if (clusterGroup) {
        attackerMap.removeLayer(clusterGroup);
        clusterGroup.clearLayers();
    }
    mapMarkers = [];
    _usedCoordinates = {};

    clusterGroup = L.markerClusterGroup({
        maxClusterRadius: 35,
        spiderfyOnMaxZoom: true,
        showCoverageOnHover: false,
        zoomToBoundsOnClick: true,
        disableClusteringAtZoom: 8,
        iconCreateFunction: createClusterIcon
    });

    ips.forEach(ip => {
        if (!ip.category) return;
        const marker = _createIpMarker(ip, false);
        if (marker) {
            mapMarkers.push(marker);
            if (!hiddenCategories.has(marker.options.category)) {
                clusterGroup.addLayer(marker);
            }
        }
    });

    attackerMap.addLayer(clusterGroup);
    _setMapStatus(mapMarkers.length === 0 ? 'No IP location data available' : '');
    refreshAttackerMapLayout(true);
}

// Breathing room around the data. The map is wider than it is tall, so the
// vertical padding is what actually sets the zoom; at 50px the outermost
// markers sat almost on the frame edge with no surrounding context.
const MARKER_FIT_PADDING = [90, 90];

// Never zoom past a global overview on load. Without a cap, an instance whose
// traffic all comes from one city would open zoomed into that city, which is
// not what a map called "IP Origins" is for — panning in is a deliberate act.
const MAX_OVERVIEW_ZOOM = 4;

// Fit the visible markers, with padding and the overview cap applied. Called
// after a load and after a category filter changes, so both paths frame the
// data the same way.
function fitToMarkers() {
    const visible = mapMarkers.filter(m => !hiddenCategories.has(m.options.category));
    if (visible.length === 0) return;
    attackerMap.fitBounds(L.featureGroup(visible).getBounds(), {
        padding: MARKER_FIT_PADDING,
        maxZoom: MAX_OVERVIEW_ZOOM,
        animate: false
    });
}

// The view before any data arrives: the whole span of longitude, and far
// enough north and south to keep every inhabited coastline off the edge.
const INHABITED_BOUNDS = [[-58, -180], [80, 180]];

// Tile source comes from the server (Config.map_*), so an operator can point
// the map at any provider — and supply the API key that CARTO now requires —
// without editing this file. Falls back to the previous hardcoded CARTO layer
// if the page did not supply one.
function _tileLayer() {
    const cfg = window.__MAP_TILES__ || {};
    return L.tileLayer(
        cfg.url || 'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',
        {
            attribution: cfg.attribution || '&copy; CartoDB | &copy; OpenStreetMap contributors',
            maxZoom: 19,
            subdomains: cfg.subdomains || 'abcd'
        }
    );
}

function _mapContainerIsVisible(mapContainer) {
    return Boolean(
        mapContainer &&
        mapContainer.isConnected &&
        mapContainer.getClientRects().length &&
        mapContainer.clientWidth > 0 &&
        mapContainer.clientHeight > 0
    );
}

function _nextMapFrame() {
    return new Promise(resolve => requestAnimationFrame(resolve));
}

// Keep status messages outside Leaflet's own panes. Replacing the map
// container's innerHTML leaves the Leaflet instance alive but destroys the
// DOM it owns, which makes every later reload appear permanently blank.
function _setMapStatus(message, isError = false) {
    const mapContainer = document.getElementById('attacker-map');
    if (!mapContainer) return;

    let status = document.getElementById('map-status-overlay');
    if (!message) {
        if (status) status.remove();
        return;
    }

    if (!status) {
        status = document.createElement('div');
        status.id = 'map-status-overlay';
        status.className = 'map-status-overlay';
        mapContainer.appendChild(status);
    }
    status.classList.toggle('is-error', isError);
    status.textContent = message;
}

// Leaflet caches the container dimensions. If the map is created inside an
// Alpine x-show panel, those dimensions can describe the hidden/narrow panel
// and only one corner of the tile grid is requested. Two animation frames let
// Alpine and the browser finish layout before Leaflet measures and reframes.
async function refreshAttackerMapLayout(refitMarkers = true) {
    if (!attackerMap) return false;
    const mapContainer = attackerMap.getContainer();

    await _nextMapFrame();
    await _nextMapFrame();
    if (!_mapContainerIsVisible(mapContainer)) return false;

    attackerMap.invalidateSize({ animate: false, pan: false });
    if (clusterGroup && typeof clusterGroup.refreshClusters === 'function') {
        clusterGroup.refreshClusters();
    }
    if (refitMarkers) {
        fitToMarkers();
    }
    return true;
}

function _observeMapContainer(mapContainer) {
    if (mapResizeObserver || typeof ResizeObserver === 'undefined') return;

    let previousWidth = 0;
    let previousHeight = 0;
    mapResizeObserver = new ResizeObserver(entries => {
        const box = entries[0] && entries[0].contentRect;
        if (!box || box.width < 1 || box.height < 1) return;
        if (box.width === previousWidth && box.height === previousHeight) return;
        previousWidth = box.width;
        previousHeight = box.height;

        if (mapResizeFrame) cancelAnimationFrame(mapResizeFrame);
        mapResizeFrame = requestAnimationFrame(() => {
            mapResizeFrame = null;
            // Preserve a view the user has panned or zoomed while still
            // requesting tiles for the map's new dimensions.
            refreshAttackerMapLayout(false);
        });
    });
    mapResizeObserver.observe(mapContainer);
}

async function initializeAttackerMap() {
    // Alpine can invoke the tab method and x-init during the same render.
    // Share one promise so both callers cannot create Leaflet on the same DOM
    // node concurrently.
    if (mapInitializationPromise) return mapInitializationPromise;
    mapInitializationPromise = _initializeAttackerMap();
    try {
        return await mapInitializationPromise;
    } finally {
        mapInitializationPromise = null;
    }
}

async function _initializeAttackerMap() {
    const mapContainer = document.getElementById('attacker-map');
    if (!mapContainer) return false;
    if (attackerMap) {
        const visible = await refreshAttackerMapLayout(true);
        if (!visible) return false;

        // Retry a request that failed during initial page load. The Leaflet
        // instance remains intact, so recovery does not require a reload.
        if (!mapDataLoaded) {
            const limit = _getMapLimit();
            try {
                await fetchAndBuildMap(limit, _getMapSortBy());
                mapDataLoaded = true;
                _setMapStatus(mapMarkers.length === 0 ? 'No IP location data available' : '');
            } catch (err) {
                console.error('Error loading IP locations:', err);
                _setMapStatus(`Failed to load IP locations: ${err.message}`, true);
                return false;
            }
        }
        return true;
    }

    // x-init also runs for an x-show panel that starts hidden. Defer creation
    // until switchToOverview calls us again with a measurable container.
    await _nextMapFrame();
    await _nextMapFrame();
    if (!_mapContainerIsVisible(mapContainer)) return false;

    try {
        attackerMap = L.map('attacker-map', {
            center: [25, 5],
            // Half-level zoom steps. Fractional zoom is what lets the default
            // view fit the frame instead of snapping to a whole level and
            // leaving bands of empty ocean; finer than this made the wheel
            // crawl, because a trackpad's small deltas each round to a tiny
            // step.
            zoomSnap: 0.5,
            // Wheel speed, in pixels of scroll per zoom level — higher is
            // gentler. 15 made a single mouse notch jump several levels, so
            // the map overshot whatever the reader was aiming at. 120 puts
            // one notch at roughly half a level, which is the step zoomSnap
            // is set up for; the debounce coalesces a trackpad's flurry of
            // small deltas into that same step instead of stacking them.
            wheelPxPerZoomLevel: 120,
            wheelDebounceTime: 40,
            zoom: 2,
            layers: [
                _tileLayer()
            ]
        });
        liveAttackLayer = L.layerGroup().addTo(attackerMap);
        _observeMapContainer(mapContainer);

        // Fit the inhabited latitude band to the frame. The right zoom depends
        // on the container, which changes with the breakpoint, so letting
        // Leaflet solve it beats a hardcoded value that only suits one width.
        attackerMap.fitBounds(INHABITED_BOUNDS, { animate: false, padding: [0, 0] });

        const limit = _getMapLimit();

        await fetchAndBuildMap(limit, _getMapSortBy());
        mapDataLoaded = true;
        await refreshAttackerMapLayout(true);
        return true;

    } catch (err) {
        console.error('Error initializing attacker map:', err);
        _setMapStatus(`Failed to load map: ${err.message}`, true);
        return false;
    }
}

async function reloadMapWithLimit(limit) {
    if (!attackerMap) {
        const initialized = await initializeAttackerMap();
        if (!initialized) return;
    }

    const mapContainer = document.getElementById('attacker-map');
    const previousOverlay = document.getElementById('map-loading-overlay');
    if (previousOverlay) previousOverlay.remove();
    _setMapStatus('');
    const overlay = document.createElement('div');
    overlay.id = 'map-loading-overlay';
    overlay.style.cssText = 'position:absolute;top:0;left:0;right:0;bottom:0;background:rgba(13,17,23,0.7);display:flex;align-items:center;justify-content:center;z-index:1000;color:var(--text-dim);font-size:14px;';
    overlay.textContent = 'Loading IPs...';
    overlay.setAttribute('role', 'status');
    mapContainer.style.position = 'relative';
    mapContainer.appendChild(overlay);

    try {
        await fetchAndBuildMap(limit);
        mapDataLoaded = true;
    } catch (err) {
        mapDataLoaded = false;
        console.error('Error reloading map:', err);
        _setMapStatus(`Failed to load IP locations: ${err.message}`, true);
    } finally {
        const existing = document.getElementById('map-loading-overlay');
        if (existing) existing.remove();
    }
}

// How many IPs the map draws: the toolbar's "Show" select.
function _getMapLimit() {
    const select = document.getElementById('map-limit-select');
    return select ? select.value : '1000';
}

async function reloadMapWithSort() {
    if (!attackerMap) return;
    await reloadMapWithLimit(_getMapLimit());
}

// Update map filters based on checkbox selection
function updateMapFilters() {
    if (!attackerMap || !clusterGroup) return;

    hiddenCategories.clear();
    document.querySelectorAll('.map-filter').forEach(cb => {
        const category = cb.getAttribute('data-category');
        if (category && !cb.checked) hiddenCategories.add(category);
    });

    // Rebuild cluster group with only visible markers
    clusterGroup.clearLayers();
    const visible = mapMarkers.filter(m => !hiddenCategories.has(m.options.category));
    clusterGroup.addLayers(visible);
    if (visible.length > 0) fitToMarkers();
}

// Generate radar chart SVG for map panel popups
function generateMapPanelRadarChart(categoryScores) {
    if (!categoryScores || Object.keys(categoryScores).length === 0) {
        return '<div style="color: var(--text-dim); text-align: center; padding: 20px;">No category data available</div>';
    }

    let html = '<div style="display: flex; flex-direction: column; align-items: center;">';
    html += '<svg class="radar-chart" viewBox="-30 -30 260 260" preserveAspectRatio="xMidYMid meet" style="width: 160px; height: 160px;">';

    const scores = {
        attacker: categoryScores.attacker || 0,
        good_crawler: categoryScores.good_crawler || 0,
        bad_crawler: categoryScores.bad_crawler || 0,
        regular_user: categoryScores.regular_user || 0,
        unknown: categoryScores.unknown || 0
    };

    const maxScore = Math.max(...Object.values(scores), 1);
    const minVisibleRadius = 0.15;
    const normalizedScores = {};

    Object.keys(scores).forEach(key => {
        normalizedScores[key] = minVisibleRadius + (scores[key] / maxScore) * (1 - minVisibleRadius);
    });

    const colors = { ...krawlCategoryColors(), unknown: krawlToken('--text-dim') };

    const labels = {
        attacker: 'Attacker',
        good_crawler: 'Good Bot',
        bad_crawler: 'Bad Bot',
        regular_user: 'User',
        unknown: 'Unknown'
    };

    const cx = 100, cy = 100, maxRadius = 75;
    for (let i = 1; i <= 5; i++) {
        const r = (maxRadius / 5) * i;
        html += `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--line)" stroke-width="0.5"/>`;
    }

    const angles = [0, 72, 144, 216, 288];
    const keys = ['good_crawler', 'regular_user', 'unknown', 'bad_crawler', 'attacker'];

    angles.forEach((angle, i) => {
        const rad = (angle - 90) * Math.PI / 180;
        const x2 = cx + maxRadius * Math.cos(rad);
        const y2 = cy + maxRadius * Math.sin(rad);
        html += `<line x1="${cx}" y1="${cy}" x2="${x2}" y2="${y2}" stroke="var(--line)" stroke-width="0.5"/>`;

        const labelDist = maxRadius + 35;
        const lx = cx + labelDist * Math.cos(rad);
        const ly = cy + labelDist * Math.sin(rad);
        html += `<text x="${lx}" y="${ly}" fill="var(--text-dim)" font-size="12" text-anchor="middle" dominant-baseline="middle">${labels[keys[i]]}</text>`;
    });

    let points = [];
    angles.forEach((angle, i) => {
        const normalizedScore = normalizedScores[keys[i]];
        const rad = (angle - 90) * Math.PI / 180;
        const r = normalizedScore * maxRadius;
        const x = cx + r * Math.cos(rad);
        const y = cy + r * Math.sin(rad);
        points.push(`${x},${y}`);
    });

    const dominantKey = Object.keys(scores).reduce((a, b) => scores[a] > scores[b] ? a : b);
    const dominantColor = colors[dominantKey];

    html += `<polygon points="${points.join(' ')}" fill="${dominantColor}" fill-opacity="0.4" stroke="${dominantColor}" stroke-width="2.5"/>`;

    angles.forEach((angle, i) => {
        const normalizedScore = normalizedScores[keys[i]];
        const rad = (angle - 90) * Math.PI / 180;
        const r = normalizedScore * maxRadius;
        const x = cx + r * Math.cos(rad);
        const y = cy + r * Math.sin(rad);
        html += `<circle cx="${x}" cy="${y}" r="4.5" fill="${colors[keys[i]]}" stroke="var(--bg)" stroke-width="2"/>`;
    });

    html += '</svg>';
    html += '</div>';
    return html;
}
