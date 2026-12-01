import {defineConfig} from 'vite';

export default defineConfig({
  build: {
    outDir: 'assets/privy',
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      input: 'src/privy-auth.jsx',
      output: {
        format: 'es',
        entryFileNames: 'privy-auth.js',
        chunkFileNames: 'chunks/[name]-[hash].js',
        assetFileNames: 'assets/[name]-[hash][extname]'
      }
    }
  }
});

