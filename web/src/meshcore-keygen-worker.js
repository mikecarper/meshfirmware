import { findMeshCoreKey, meshCoreKeyPrefix } from './meshcore-keygen.js';

self.onmessage = ({ data }) => {
  const prefix = meshCoreKeyPrefix(data);
  const batchSize = 64;
  let attempts = 0;
  let lastUpdate = performance.now();
  try {
    for (;;) {
      const key = findMeshCoreKey(prefix, batchSize);
      if (key) {
        self.postMessage({ type:'result', key, attempts:attempts + key.attempts });
        return;
      }
      attempts += batchSize;
      const now = performance.now();
      if (now - lastUpdate >= 500) {
        self.postMessage({ type:'progress', attempts });
        lastUpdate = now;
      }
    }
  } catch {
    self.postMessage({ type:'error' });
  }
};
