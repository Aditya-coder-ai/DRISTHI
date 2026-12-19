import './styles/tokens.css';
import './styles/main.css';
import { initCodeCard } from './components/codeCard';
import { initModals } from './components/modals';
import {
  initAnchorLinks,
  initCounters,
  initHeroIntro,
  initKillChainLogStream,
  initLiveCounters,
  initScrollReveals,
  initSmoothScroll,
  initVizTriggers,
} from './components/motion';
import { initPlansSlider } from './components/plans';
import { initQuickstartForm } from './components/quickstart';
import { initMobileMenu, renderPageContent, updateModeStatus } from './components/render';
import { LiveBridge } from './lib/liveBridge';
import { initVideoStages } from './webgl/stage';

// 1. Render DRISHTI copy and semantic structure into locked visual layout
renderPageContent();
initMobileMenu();

// 2. Smooth scroll & in-page anchor delegation
const lenis = initSmoothScroll();
initAnchorLinks(lenis);

// 3. Interactive code cards, footprint slider, and kill-chain demo form
const heroCode = initCodeCard(document.querySelector<HTMLElement>('[data-code="hero"]'), 'hero');
const quickstartCode = initCodeCard(document.querySelector<HTMLElement>('[data-code="send"]'), 'send');
initPlansSlider();
initQuickstartForm([heroCode, quickstartCode]);

// 4. Simulated counters, log stream, and visual triggers (controller-backed for live mode)
const counters = initLiveCounters();
const logStream = initKillChainLogStream();
initVizTriggers();

// 5. Automatic live-backend detection & zero-friction demo fallback
const bridge = new LiveBridge({
  onStateChange(state) {
    updateModeStatus(state);
    if (state.mode === 'live') {
      counters.pauseSimulation();
      logStream.pauseSimulation();
    } else {
      counters.resumeSimulation();
      logStream.resumeSimulation();
    }
  },
  onStats(stats) {
    counters.setLiveCounter(stats.total_events);
  },
  onLiveEvent(row, increment) {
    logStream.pushLiveLogRow(row);
    if (increment > 0) {
      counters.incrementLiveCounter(increment);
    }
  },
});

// 6. Accessible modals wired directly to LiveBridge workspace connect/disconnect
initModals(bridge);

bridge.start();
window.addEventListener('beforeunload', () => bridge.stop(), { once: true });

// 7. WebGL2 bird videos, grain, halation, and halftone cursor lens
initVideoStages();

// 8. Motion choreography (respects prefers-reduced-motion)
initHeroIntro();
initScrollReveals();
initCounters();
