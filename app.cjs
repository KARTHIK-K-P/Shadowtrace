// CommonJS bootstrap for cPanel Phusion Passenger ("Application startup file": app.cjs)
import('./server/index.js').catch((err) => {
  console.error('Failed to start ShadowTrace:', err);
  process.exit(1);
});
