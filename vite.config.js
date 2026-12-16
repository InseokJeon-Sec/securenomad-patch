import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';

// 상대 경로라서 patch.securenomad.kr 과 github.io/patch-first/ 양쪽에서 모두 열린다
export default defineConfig({base: './', plugins: [react()]});
