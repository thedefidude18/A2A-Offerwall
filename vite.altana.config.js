import { defineConfig } from 'vite';

export default defineConfig({
  build: {
    outDir: 'assets/altana',
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      input: 'src/altana-wallet.js',
      output: {
        format: 'es',
        entryFileNames: 'altana-wallet.js',
        chunkFileNames: 'chunks/[name]-[hash].js',
        assetFileNames: 'assets/[name]-[hash][extname]'
      }
    }
  }
});
