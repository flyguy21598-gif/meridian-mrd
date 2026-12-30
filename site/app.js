(() => {
  const RELEASE_BASE = "https://github.com/flyguy21598-gif/meridian-mrd/releases/download/v0.9.0-rc.3";

  const COMMANDS = {
    docker: `# Clone and launch a self-healing public testnet seed node (TCP 19401)
git clone https://github.com/flyguy21598-gif/meridian-mrd.git
cd meridian-mrd
docker compose -f deploy/docker-compose.seed.yml up -d --build

# Verify pinned public testnet genesis hash
curl -s http://127.0.0.1:18400/api/v1/info | jq '{version, preset, network_magic, genesis_hash}'`,

    linux: `# Download v0.9.0-rc.3 Linux x86_64 binary + verify SHA-256
curl -LO ${RELEASE_BASE}/meridian-node-x86_64-unknown-linux-gnu
curl -LO ${RELEASE_BASE}/SHA256SUMS.txt
grep meridian-node-x86_64-unknown-linux-gnu SHA256SUMS.txt | sha256sum -c -
chmod +x meridian-node-x86_64-unknown-linux-gnu

# Run a read-only public testnet node connected to live US-East & US-West seeds
./meridian-node-x86_64-unknown-linux-gnu \\
  --public-testnet --public-read-only \\
  --peer 104.236.10.219:19401 \\
  --peer 142.93.90.122:19401 \\
  --data-dir ./meridian_testnet_data \\
  --http-addr 127.0.0.1:18400 --p2p-addr 0.0.0.0:19401`,

    macos: `# Download v0.9.0-rc.3 macOS Apple Silicon binary + verify SHA-256
curl -LO ${RELEASE_BASE}/meridian-node-aarch64-apple-darwin
curl -LO ${RELEASE_BASE}/SHA256SUMS.txt
grep meridian-node-aarch64-apple-darwin SHA256SUMS.txt | shasum -a 256 -c -
chmod +x meridian-node-aarch64-apple-darwin

# Run a read-only public testnet node connected to live US-East & US-West seeds
./meridian-node-aarch64-apple-darwin \\
  --public-testnet --public-read-only \\
  --peer 104.236.10.219:19401 \\
  --peer 142.93.90.122:19401 \\
  --data-dir ./meridian_testnet_data \\
  --http-addr 127.0.0.1:18400 --p2p-addr 0.0.0.0:19401`,

    windows: `# PowerShell: download v0.9.0-rc.3 Windows x86_64 binary
Invoke-WebRequest "${RELEASE_BASE}/meridian-node-x86_64-pc-windows-msvc.exe" -OutFile meridian-node.exe
Invoke-WebRequest "${RELEASE_BASE}/SHA256SUMS.txt" -OutFile SHA256SUMS.txt
Get-FileHash .\\meridian-node.exe -Algorithm SHA256

# Run a read-only public testnet node connected to live US-East & US-West seeds
.\\meridian-node.exe --public-testnet --public-read-only \`
  --peer 104.236.10.219:19401 --peer 142.93.90.122:19401 \`
  --data-dir .\\meridian_testnet_data \`
  --http-addr 127.0.0.1:18400 --p2p-addr 0.0.0.0:19401`
  };

  const codeEl = document.getElementById("quickstart-code");
  const tabBtns = document.querySelectorAll(".tab-btn");
  let activePlatform = "docker";

  function renderCommand(platform) {
    activePlatform = platform;
    codeEl.textContent = COMMANDS[platform] || COMMANDS.docker;
    tabBtns.forEach((btn) => {
      const isMatch = btn.dataset.platform === platform;
      btn.classList.toggle("active", isMatch);
      btn.setAttribute("aria-selected", String(isMatch));
    });
  }

  tabBtns.forEach((btn) => {
    btn.addEventListener("click", () => renderCommand(btn.dataset.platform));
  });
  renderCommand(activePlatform);

  function bindCopy(button, getText) {
    if (!button) return;
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(getText());
        const prev = button.textContent;
        button.textContent = "Copied";
        setTimeout(() => { button.textContent = prev; }, 1400);
      } catch {
        button.textContent = "Copy failed";
        setTimeout(() => { button.textContent = "Copy"; }, 1400);
      }
    });
  }

  bindCopy(document.getElementById("copy-genesis-btn"), () =>
    document.getElementById("copy-genesis-btn").dataset.copy
  );
  bindCopy(document.getElementById("copy-cmd-btn"), () => COMMANDS[activePlatform]);

  // Audit claim tier filter
  const filterBtns = document.querySelectorAll(".filter-btn");
  const auditRows = document.querySelectorAll("#audit-tbody tr");

  filterBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const tier = btn.dataset.tier;
      filterBtns.forEach((b) => b.classList.toggle("active", b === btn));
      auditRows.forEach((row) => {
        row.style.display = tier === "all" || row.dataset.tier === tier ? "" : "none";
      });
    });
  });
})();
