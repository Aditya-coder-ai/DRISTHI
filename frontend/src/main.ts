import './styles/tokens.css';
import './styles/main.css';
import { initCodeCard } from './components/codeCard';
import { initModals } from './components/modals';
import {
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
import { initMobileMenu, renderPageContent } from './components/render';
import { initVideoStages } from './webgl/stage';

// 1. Render DRISHTI copy and semantic structure into locked Wingspan layout
renderPageContent();
initMobileMenu();

// 2. Smooth scroll & modals
initSmoothScroll();
initModals();

// 3. Interactive code cards, footprint slider, and kill-chain demo form
initCodeCard(document.querySelector<HTMLElement>('[data-code="hero"]'), 'hero');
const quickstartCode = initCodeCard(document.querySelector<HTMLElement>('[data-code="send"]'), 'send');
initPlansSlider();
initQuickstartForm(quickstartCode);

// 4. Live counters, log stream, and visual triggers
initLiveCounters();
initKillChainLogStream();
initVizTriggers();

// 5. WebGL2 bird videos, grain, halation, and halftone cursor lens
initVideoStages();

// 6. Motion choreography (respects prefers-reduced-motion)
initHeroIntro();
initScrollReveals();
initCounters();
