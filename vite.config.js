import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

export default defineConfig({
  base: './',
  plugins: [tailwindcss()],
  test: {
    environment: 'node',
    include: ['tests/**/*.test.js'],
    coverage: { include: ['src/jwt-core.js', 'src/crypto-utils.js'] },
  },
});
