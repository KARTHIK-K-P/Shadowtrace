import React, { useEffect, useRef } from 'react';

export default function ParticleCanvas({ className = 'bg-canvas', countDivisor = 25000 }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let rafId = 0;
    let w = 0;
    let h = 0;

    const resize = () => {
      const parent = canvas.parentElement;
      w = canvas.width = parent ? parent.clientWidth || window.innerWidth : window.innerWidth;
      h = canvas.height = parent ? parent.clientHeight || window.innerHeight : window.innerHeight;
    };
    resize();
    window.addEventListener('resize', resize);

    const nodeCount = Math.min(55, Math.max(18, Math.floor((w * h) / countDivisor)));
    const dotCount = 28;
    const linkDist = 140;
    const rand = (a, b) => a + Math.random() * (b - a);

    const particles = Array.from({ length: nodeCount }, () => ({
      x: rand(0, w),
      y: rand(0, h),
      vx: rand(-0.13, 0.13),
      vy: rand(-0.13, 0.13),
    }));
    const dots = Array.from({ length: dotCount }, () => ({
      x: rand(0, w),
      y: rand(0, h),
      r: rand(0.6, 2),
      baseAlpha: rand(0.15, 0.65),
      tw: rand(0, Math.PI * 2),
    }));

    const draw = (t) => {
      const isLight = document.documentElement.getAttribute('data-theme') === 'light';
      ctx.clearRect(0, 0, w, h);
      for (const d of dots) {
        const alpha = d.baseAlpha * (0.5 + 0.5 * Math.sin(t * 0.001 + d.tw));
        ctx.beginPath();
        ctx.fillStyle = isLight ? `rgba(234, 88, 12, ${alpha * 0.55})` : `rgba(255, 150, 60, ${alpha})`;
        ctx.arc(d.x, d.y, d.r, 0, Math.PI * 2);
        ctx.fill();
      }
      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];
        p.x += p.vx;
        p.y += p.vy;
        if (p.x < 0 || p.x > w) p.vx *= -1;
        if (p.y < 0 || p.y > h) p.vy *= -1;

        for (let j = i + 1; j < particles.length; j++) {
          const q = particles[j];
          const dist = Math.hypot(p.x - q.x, p.y - q.y);
          if (dist < linkDist) {
            ctx.strokeStyle = isLight
              ? `rgba(234, 88, 12, ${(1 - dist / linkDist) * 0.16})`
              : `rgba(255, 106, 26, ${(1 - dist / linkDist) * 0.13})`;
            ctx.lineWidth = 0.8;
            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(q.x, q.y);
            ctx.stroke();
          }
        }
        ctx.beginPath();
        ctx.fillStyle = isLight ? 'rgba(234, 88, 12, 0.38)' : 'rgba(255, 138, 76, 0.42)';
        ctx.arc(p.x, p.y, 1.25, 0, Math.PI * 2);
        ctx.fill();
      }
      rafId = requestAnimationFrame(draw);
    };

    rafId = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
    };
  }, [countDivisor]);

  return <canvas ref={canvasRef} className={className} aria-hidden="true" />;
}
