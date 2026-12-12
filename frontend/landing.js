(function(){
  const lines = [
    "$ pentrix scan --target https://demo.testfire.net --mode deep",
    "✓ authorization confirmed · demo target",
    "→ TARGET   scope locked to demo.testfire.net",
    "→ AUDIT    HTTP 200 · Apache-Coyote/1.1",
    "→ DISCOVER subfinder + httpx + ffuf + katana",
    "→ NUCLEI   read-only templates · tech → CVE (NVD)",
    "→ NMAP     open ports inventoried",
    "→ VERIFY   live replay · confirmed findings gated",
    "→ REPORT   AR+EN summary · professional PDF ready",
    "session completed · Deep · bilingual report exported",
  ];
  const term = document.getElementById('termDemo');
  const pipe = document.getElementById('pipeMini');
  if (term && pipe) {
    for (let i=0;i<9;i++){ const el=document.createElement('i'); pipe.appendChild(el); }
    let i=0, p=0;
    function tick(){
      if(i<lines.length){
        term.textContent += (term.textContent?"\n":"") + lines[i];
        if(p<9){ pipe.children[p].classList.add('on'); p++; }
        i++; setTimeout(tick, 520);
      } else {
        setTimeout(()=>{ term.textContent=""; [...pipe.children].forEach(c=>c.classList.remove('on')); i=0;p=0; tick(); }, 2800);
      }
    }
    tick();
  }

  const obs = new IntersectionObserver((entries)=>{
    entries.forEach(e=>{ if(e.isIntersecting) e.target.classList.add('in'); });
  },{threshold:0.12});
  document.querySelectorAll('.reveal').forEach(el=>obs.observe(el));

  const toggle = document.getElementById('navToggle');
  const links = document.querySelector('.lnav-links');
  if(toggle && links) toggle.addEventListener('click', ()=> links.classList.toggle('open'));
})();
