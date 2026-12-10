(function () {
  'use strict';

  const canvas = document.getElementById('landing-particles');
  if (!canvas) return;

  const context = canvas.getContext('2d');
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  let width = 0;
  let height = 0;
  let particles = [];
  let frame = 0;

  function resize() {
    const bounds = canvas.getBoundingClientRect();
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    width = bounds.width;
    height = bounds.height;
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    context.setTransform(ratio, 0, 0, ratio, 0, 0);
    const count = Math.min(110, Math.round((width * height) / 10500));
    particles = Array.from({ length: count }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      length: 2 + Math.random() * 3,
      speed: 0.12 + Math.random() * 0.35,
      hue: 218 + Math.random() * 70,
      alpha: 0.35 + Math.random() * 0.55
    }));
    draw(!reduceMotion.matches);
  }

  function draw(animate) {
    context.clearRect(0, 0, width, height);
    for (const particle of particles) {
      const gradient = context.createLinearGradient(particle.x, particle.y, particle.x + particle.length, particle.y + particle.length * 0.35);
      gradient.addColorStop(0, `hsla(${particle.hue}, 92%, 62%, 0)`);
      gradient.addColorStop(1, `hsla(${particle.hue}, 92%, 62%, ${particle.alpha})`);
      context.strokeStyle = gradient;
      context.lineWidth = 2;
      context.lineCap = 'round';
      context.beginPath();
      context.moveTo(particle.x, particle.y);
      context.lineTo(particle.x + particle.length, particle.y + particle.length * 0.35);
      context.stroke();
      if (animate) {
        particle.y -= particle.speed;
        particle.x += particle.speed * 0.18;
        if (particle.y < -5) {
          particle.y = height + 5;
          particle.x = Math.random() * width;
        }
        if (particle.x > width + 5) particle.x = -5;
      }
    }
    if (animate) frame = window.requestAnimationFrame(() => draw(true));
  }

  const observer = new ResizeObserver(resize);
  observer.observe(canvas.parentElement);
  reduceMotion.addEventListener('change', () => {
    window.cancelAnimationFrame(frame);
    draw(!reduceMotion.matches);
  });
})();
