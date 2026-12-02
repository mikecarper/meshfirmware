import { meshCoreKeyPrefix } from './meshcore-keygen.js';

export function mountMeshCoreKeygen(getElement, download) {
  const input = getElement('meshcore-key-prefix');
  const generate = getElement('meshcore-key-generate');
  const clear = getElement('meshcore-key-clear');
  const output = getElement('meshcore-key-output');
  const status = getElement('meshcore-key-status');
  const publicKey = getElement('meshcore-key-public');
  const privateKey = getElement('meshcore-key-private');
  const reveal = getElement('meshcore-key-reveal');
  let worker;

  function stop() {
    worker?.terminate();
    worker = null;
    input.disabled = false;
    generate.disabled = false;
    clear.textContent = 'Clear keys';
  }

  function clearKeys() {
    output.hidden = true;
    publicKey.value = '';
    privateKey.value = '';
    privateKey.type = 'password';
    reveal.textContent = 'Show';
    clear.hidden = true;
  }

  generate.onclick = () => {
    try {
      const prefix = meshCoreKeyPrefix(input.value);
      clearKeys();
      const started = performance.now();
      const job = new Worker(new URL('./meshcore-keygen-worker.js', import.meta.url), { type:'module' });
      worker = job;
      input.disabled = true;
      generate.disabled = true;
      clear.hidden = false;
      clear.textContent = 'Cancel';
      status.textContent = 'Searching for a matching identity…';
      const failed = () => {
        if (worker !== job) return;
        stop();
        clearKeys();
        status.textContent = 'Key generation failed. Try again.';
      };
      job.onerror = failed;
      job.onmessage = ({ data }) => {
        if (worker !== job) return;
        const elapsed = Math.floor((performance.now() - started) / 1000);
        if (data.type === 'progress') {
          status.textContent = `Searching · ${data.attempts.toLocaleString()} keys checked · ${elapsed}s elapsed`;
        } else if (data.type === 'result') {
          stop();
          publicKey.value = data.key.public_key;
          privateKey.value = data.key.private_key;
          output.hidden = false;
          status.textContent = `Key generated after ${data.attempts.toLocaleString()} attempts.`;
        } else {
          failed();
        }
      };
      job.postMessage(prefix);
    } catch (error) {
      stop();
      status.textContent = error.message;
    }
  };
  clear.onclick = () => {
    const searching = !!worker;
    stop();
    clearKeys();
    status.textContent = searching ? 'Key search canceled.' : 'Keys cleared.';
  };
  reveal.onclick = () => {
    const show = privateKey.type === 'password';
    privateKey.type = show ? 'text' : 'password';
    reveal.textContent = show ? 'Hide' : 'Show';
  };
  getElement('meshcore-key-download').onclick = () => {
    if (output.hidden) return;
    const backup = { public_key:publicKey.value, private_key:privateKey.value };
    download(`meshcore-identity-${backup.public_key.slice(0, 8)}.json`, JSON.stringify(backup, null, 2), 'application/json');
  };
}
