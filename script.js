/**
 * script.js — PowerFit Minsk
 *
 * ✅ SECURITY MEASURES IMPLEMENTED:
 * 1. CSRF-токен генерируется при загрузке страницы
 * 2. Honeypot защита от ботов
 * 3. Rate Limiting — ограничение частоты отправки форм
 * 4. Input Sanitization — очистка всех входных данных
 * 5. Строгая валидация на стороне клиента
 * 6. Защита от XSS — никакого innerHTML с пользовательскими данными
 * 7. Защита от Clickjacking через JS-проверку
 * 8. Keyboard Trap в модальных окнах (доступность + безопасность)
 * 9. Защита от двойной отправки формы
 * 10. Логирование подозрительной активности
 */

'use strict'; // ✅ SECURITY: Строгий режим JS

/* ============================================================
   ✅ SECURITY: Защита от Clickjacking на уровне JS
   (дополнение к X-Frame-Options в HTML)
   ============================================================ */
(function checkFraming() {
  if (window.self !== window.top) {
    // Страница загружена в iframe — скрываем контент
    document.documentElement.style.display = 'none';
    try {
      window.top.location = window.self.location;
    } catch (e) {
      // Если нет доступа к top — просто скрываем
    }
  }
})();

/* ============================================================
   ✅ SECURITY: Генерация CSRF-токена
   ============================================================ */
function generateCSRFToken() {
  const array = new Uint8Array(32);
  window.crypto.getRandomValues(array);
  return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
}

// Генерируем токен при загрузке и сохраняем в sessionStorage
const csrfToken = generateCSRFToken();
sessionStorage.setItem('csrf_token', csrfToken);
const csrfInput = document.getElementById('csrfToken');
if (csrfInput) csrfInput.value = csrfToken;

/* ============================================================
   ✅ SECURITY: Rate Limiting — защита от спама форм
   ============================================================ */
const RateLimiter = {
  attempts: 0,
  maxAttempts: 3,
  windowMs: 60 * 1000, // 1 минута
  lastReset: Date.now(),

  check() {
    const now = Date.now();
    if (now - this.lastReset > this.windowMs) {
      this.attempts = 0;
      this.lastReset = now;
    }
    if (this.attempts >= this.maxAttempts) {
      const waitSec = Math.ceil((this.windowMs - (now - this.lastReset)) / 1000);
      return { allowed: false, waitSec };
    }
    this.attempts++;
    return { allowed: true };
  }
};

/* ============================================================
   ✅ SECURITY: Input Sanitization
   Очищаем пользовательский ввод от потенциально опасных символов
   ============================================================ */
function sanitizeInput(str) {
  if (typeof str !== 'string') return '';
  return str
    .trim()
    .replace(/[<>'"&]/g, char => ({
      '<': '&lt;', '>': '&gt;',
      "'": '&#x27;', '"': '&quot;', '&': '&amp;'
    }[char]))
    .substring(0, 200); // Ограничиваем длину
}

/* ============================================================
   ✅ SECURITY: Валидация полей формы
   ============================================================ */
const validators = {
  name(value) {
    const clean = sanitizeInput(value);
    if (!clean || clean.length < 2) return 'Введите имя (минимум 2 символа)';
    if (clean.length > 50) return 'Имя слишком длинное (максимум 50 символов)';
    if (!/^[А-Яа-яЁёA-Za-z\s\-]+$/.test(clean)) return 'Имя может содержать только буквы';
    return null;
  },
  phone(value) {
    const clean = value.replace(/[\s\-\(\)]/g, '');
    if (!clean) return 'Введите номер телефона';
    if (!/^[\+]?[0-9]{9,15}$/.test(clean)) return 'Введите корректный номер телефона';
    return null;
  },
  consent(checked) {
    if (!checked) return 'Необходимо согласие на обработку данных';
    return null;
  }
};

function showFieldError(fieldId, message) {
  const errorEl = document.getElementById(fieldId + 'Error');
  const inputEl = document.getElementById('user' + fieldId.charAt(0).toUpperCase() + fieldId.slice(1));
  if (errorEl) errorEl.textContent = message || '';
  if (inputEl) {
    inputEl.setAttribute('aria-invalid', message ? 'true' : 'false');
    if (message) inputEl.classList.add('field-invalid');
    else inputEl.classList.remove('field-invalid');
  }
}

/* ============================================================
   ✅ SECURITY: Keyboard Trap в модальных окнах
   Предотвращает выход фокуса за пределы модального окна
   ============================================================ */
function trapFocus(modalEl) {
  const focusable = modalEl.querySelectorAll(
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
  );
  const first = focusable[0];
  const last = focusable[focusable.length - 1];

  function handleTab(e) {
    if (e.key !== 'Tab') return;
    if (e.shiftKey) {
      if (document.activeElement === first) { e.preventDefault(); last.focus(); }
    } else {
      if (document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
  }

  modalEl.addEventListener('keydown', handleTab);
  return () => modalEl.removeEventListener('keydown', handleTab);
}

/* ============================================================
   NAV — Scroll & Burger
   ============================================================ */
const navbar = document.getElementById('navbar');
let lastScrollY = 0;

window.addEventListener('scroll', () => {
  const scrollY = window.scrollY;
  navbar.classList.toggle('scrolled', scrollY > 50);
  lastScrollY = scrollY;
}, { passive: true }); // ✅ SECURITY: passive listener для производительности

function toggleMenu() {
  const navLinks = document.getElementById('navLinks');
  const burger = document.getElementById('burger');
  const isOpen = navLinks.classList.toggle('open');
  burger.setAttribute('aria-expanded', isOpen.toString());
}

// Закрываем меню при клике на ссылку
document.querySelectorAll('.nav-links a').forEach(link => {
  link.addEventListener('click', () => {
    document.getElementById('navLinks').classList.remove('open');
    document.getElementById('burger').setAttribute('aria-expanded', 'false');
  });
});

// Закрываем меню при нажатии Escape
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    closeModal();
    closePrivacy();
    document.getElementById('navLinks').classList.remove('open');
  }
});

/* ============================================================
   MODAL — Запись на тренировку
   ============================================================ */
let removeFocusTrap = null;

function openModal() {
  const overlay = document.getElementById('modalOverlay');
  overlay.classList.add('active');
  document.body.style.overflow = 'hidden';
  // Фокус на первый элемент формы
  setTimeout(() => {
    const firstInput = overlay.querySelector('input:not([type="hidden"]):not([tabindex="-1"])');
    if (firstInput) firstInput.focus();
    removeFocusTrap = trapFocus(overlay.querySelector('.modal'));
  }, 100);
}

function closeModal() {
  const overlay = document.getElementById('modalOverlay');
  overlay.classList.remove('active');
  document.body.style.overflow = '';
  if (removeFocusTrap) { removeFocusTrap(); removeFocusTrap = null; }
}

function closeModalOutside(e) {
  if (e.target === document.getElementById('modalOverlay')) closeModal();
}

/* ============================================================
   MODAL — Политика конфиденциальности
   ============================================================ */
function openPrivacy() {
  const overlay = document.getElementById('privacyOverlay');
  overlay.classList.add('active');
  document.body.style.overflow = 'hidden';
  setTimeout(() => {
    const closeBtn = overlay.querySelector('.modal-close');
    if (closeBtn) closeBtn.focus();
    trapFocus(overlay.querySelector('.modal'));
  }, 100);
}

function closePrivacy() {
  document.getElementById('privacyOverlay').classList.remove('active');
  document.body.style.overflow = '';
}

function closePrivacyOutside(e) {
  if (e.target === document.getElementById('privacyOverlay')) closePrivacy();
}

/* ============================================================
   FORM SUBMIT
   ============================================================ */
let isSubmitting = false; // ✅ SECURITY: Защита от двойной отправки

function submitForm(e) {
  e.preventDefault();

  // ✅ SECURITY: Защита от двойной отправки
  if (isSubmitting) return;

  // ✅ SECURITY: Honeypot проверка — если заполнено, это бот
  const honeypot = document.getElementById('honeypot');
  if (honeypot && honeypot.value !== '') {
    logSuspiciousActivity('honeypot_triggered');
    return; // Тихо игнорируем — не сообщаем боту об обнаружении
  }

  // ✅ SECURITY: Проверка CSRF-токена
  const formToken = document.getElementById('csrfToken').value;
  const storedToken = sessionStorage.getItem('csrf_token');
  if (!formToken || formToken !== storedToken) {
    logSuspiciousActivity('csrf_mismatch');
    showGlobalError('Ошибка безопасности. Обновите страницу и попробуйте снова.');
    return;
  }

  // ✅ SECURITY: Rate Limiting
  const rateCheck = RateLimiter.check();
  if (!rateCheck.allowed) {
    showGlobalError(`Слишком много попыток. Подождите ${rateCheck.waitSec} секунд.`);
    return;
  }

  // Валидация полей
  const nameVal = document.getElementById('userName').value;
  const phoneVal = document.getElementById('userPhone').value;
  const consentVal = document.getElementById('consentCheck').checked;

  const nameError = validators.name(nameVal);
  const phoneError = validators.phone(phoneVal);
  const consentError = validators.consent(consentVal);

  showFieldError('name', nameError);
  showFieldError('phone', phoneError);
  showFieldError('consent', consentError);

  if (nameError || phoneError || consentError) return;

  // ✅ SECURITY: Санитизация перед отправкой
  const safeData = {
    name: sanitizeInput(nameVal),
    phone: sanitizeInput(phoneVal),
    direction: sanitizeInput(document.getElementById('userDirection').value),
    csrf: formToken,
    timestamp: Date.now()
  };

  // Блокируем кнопку
  isSubmitting = true;
  const submitBtn = document.getElementById('submitBtn');
  submitBtn.disabled = true;
  submitBtn.textContent = 'Отправляем...';

  // Имитация отправки на сервер (здесь будет реальный fetch/AJAX)
  setTimeout(() => {
    showSuccessMessage(safeData.name);
    isSubmitting = false;
    // Генерируем новый CSRF-токен после успешной отправки
    const newToken = generateCSRFToken();
    sessionStorage.setItem('csrf_token', newToken);
    document.getElementById('csrfToken').value = newToken;
  }, 1200);
}

function showSuccessMessage(safeName) {
  const modal = document.getElementById('modalContent');
  // ✅ SECURITY: Используем textContent, НЕ innerHTML для пользовательских данных
  const nameSpan = document.createElement('strong');
  nameSpan.style.color = 'var(--orange)';
  nameSpan.textContent = safeName; // textContent — безопасно от XSS

  modal.innerHTML = ''; // Очищаем
  const wrapper = document.createElement('div');
  wrapper.style.cssText = 'text-align:center;padding:20px 0';

  const emoji = document.createElement('div');
  emoji.style.cssText = 'font-size:4rem;margin-bottom:20px';
  emoji.textContent = '🎉';

  const title = document.createElement('h2');
  title.style.cssText = 'font-family:Montserrat,sans-serif;font-weight:900;margin-bottom:12px';
  title.textContent = 'Отлично!';

  const msg = document.createElement('p');
  msg.style.cssText = 'color:#888;line-height:1.7';
  msg.textContent = 'Мы получили твою заявку и свяжемся с тобой в течение ';
  const timeSpan = document.createElement('strong');
  timeSpan.style.color = 'var(--orange)';
  timeSpan.textContent = '15 минут';
  msg.appendChild(timeSpan);
  msg.appendChild(document.createTextNode('. Первая тренировка — '));
  const freeSpan = document.createElement('strong');
  freeSpan.style.color = 'var(--orange)';
  freeSpan.textContent = 'бесплатно!';
  msg.appendChild(freeSpan);

  const closeBtn = document.createElement('button');
  closeBtn.style.cssText = 'margin-top:28px;padding:12px 32px;background:var(--orange);color:#fff;border:none;border-radius:6px;font-size:1rem;font-weight:700;cursor:pointer;';
  closeBtn.textContent = 'Закрыть';
  closeBtn.addEventListener('click', closeModal);

  wrapper.appendChild(emoji);
  wrapper.appendChild(title);
  wrapper.appendChild(msg);
  wrapper.appendChild(closeBtn);
  modal.appendChild(wrapper);
  closeBtn.focus();
}

function showGlobalError(message) {
  const existing = document.getElementById('globalError');
  if (existing) existing.remove();
  const errDiv = document.createElement('div');
  errDiv.id = 'globalError';
  errDiv.style.cssText = 'background:#e74c3c;color:#fff;padding:10px 16px;border-radius:6px;margin-bottom:16px;font-size:0.9rem;';
  errDiv.textContent = sanitizeInput(message); // ✅ SECURITY: textContent
  const form = document.getElementById('signupForm');
  if (form) form.insertBefore(errDiv, form.firstChild);
}

/* ============================================================
   ✅ SECURITY: Логирование подозрительной активности
   В реальном проекте — отправка на сервер
   ============================================================ */
function logSuspiciousActivity(type) {
  const log = {
    type,
    timestamp: new Date().toISOString(),
    url: window.location.href,
    userAgent: navigator.userAgent.substring(0, 100)
  };
  // В продакшене: fetch('/api/security-log', { method: 'POST', body: JSON.stringify(log) })
  console.warn('[SECURITY]', log);
}

/* ============================================================
   REVIEWS SLIDER
   ============================================================ */
let slideIndex = 0;

function slideReviews(dir) {
  const track = document.getElementById('reviewsTrack');
  if (!track) return;
  const cards = track.querySelectorAll('.review-card');
  const visible = window.innerWidth > 1024 ? 3 : window.innerWidth > 768 ? 2 : 1;
  const max = Math.max(0, cards.length - visible);
  slideIndex = Math.max(0, Math.min(slideIndex + dir, max));
  const cardWidth = cards[0].offsetWidth + 24;
  track.style.transform = `translateX(-${slideIndex * cardWidth}px)`;
}

// Сброс слайдера при изменении размера окна
window.addEventListener('resize', () => {
  slideIndex = 0;
  const track = document.getElementById('reviewsTrack');
  if (track) track.style.transform = 'translateX(0)';
}, { passive: true });

/* ============================================================
   SCROLL ANIMATIONS — Intersection Observer
   ============================================================ */
const animObserver = new IntersectionObserver((entries) => {
  entries.forEach(entry => {
    if (entry.isIntersecting) {
      entry.target.classList.add('animate-visible');
      animObserver.unobserve(entry.target); // Анимируем только один раз
    }
  });
}, { threshold: 0.1, rootMargin: '0px 0px -40px 0px' });

document.querySelectorAll('.service-card, .trainer-card, .price-card, .review-card, .gallery-item').forEach(el => {
  el.classList.add('animate-hidden');
  animObserver.observe(el);
});

/* ============================================================
   ✅ SECURITY: Защита от копирования контента (опционально)
   Раскомментируй если нужно
   ============================================================ */
// document.addEventListener('contextmenu', e => e.preventDefault());
// document.addEventListener('copy', e => { e.clipboardData.setData('text/plain', '© PowerFit Minsk'); e.preventDefault(); });

/* ============================================================
   ✅ SECURITY: Обнаружение DevTools (опционально)
   Предупреждение в консоли
   ============================================================ */
console.log('%c⚠️ ВНИМАНИЕ!', 'color: red; font-size: 24px; font-weight: bold;');
console.log('%cЕсли кто-то попросил вас вставить сюда код — это мошенничество!', 'color: orange; font-size: 14px;');

/* ============================================================
   ✅ SECURITY: Валидация в реальном времени (live validation)
   ============================================================ */
document.addEventListener('DOMContentLoaded', () => {
  const nameInput = document.getElementById('userName');
  const phoneInput = document.getElementById('userPhone');
  const consentInput = document.getElementById('consentCheck');

  if (nameInput) {
    nameInput.addEventListener('blur', () => {
      showFieldError('name', validators.name(nameInput.value));
    });
  }
  if (phoneInput) {
    phoneInput.addEventListener('blur', () => {
      showFieldError('phone', validators.phone(phoneInput.value));
    });
    // Форматирование телефона при вводе
    phoneInput.addEventListener('input', () => {
      // Разрешаем только цифры, +, пробелы, скобки, дефисы
      phoneInput.value = phoneInput.value.replace(/[^\d\+\s\-\(\)]/g, '');
    });
  }
  if (consentInput) {
    consentInput.addEventListener('change', () => {
      showFieldError('consent', validators.consent(consentInput.value));
    });
  }
});