<h1>wraphp3r</h1>

<img src="wraphp3r.png" alt="wraphp3r logo">

<p>Simple and powerful tool for testing LFI (Local File Inclusion) vulnerabilities via PHP wrappers.</p>

<h2>Features</h2>

<ul>
  <li>PHP version detection and CVE-matched payloads</li>
  <li>PHP filter wrappers (base64, iconv, zlib, rot13, ...)</li>
  <li>Filter-chain RCE (LFI → RCE via <code>php://filter</code>)</li>
  <li>Path traversal with encoding / null-byte / extension bypasses</li>
  <li>Data, expect and RFI wrappers</li>
  <li>Blind LFI confirmation via OOB (interactsh / webhook.site)</li>
  <li>Log and session poisoning</li>
  <li>Automatic secret extraction (AWS, JWT, private keys, <code>.env</code>)</li>
  <li>Authenticated scans, parameter crawling, WAF detection</li>
  <li>Proxy and self-signed certificate support</li>
</ul>

<h2>Install</h2>

<pre><code class="language-bash">git clone https://github.com/csshark/wraphp3r.git
pip install requests
</code></pre>

<p>Optional but recommended — filter-chain RCE companion:</p>

<pre><code class="language-bash">python3 php_filter_chain_generator.py --install
python3 php_filter_chain_generator.py --check
</code></pre>

<p>Optional — OOB confirmation: install <code>interactsh-client</code>, or get a token from <a href="https://webhook.site">webhook.site</a>.</p>

<h2>Quick start</h2>

<pre><code class="language-bash"># basic LFI check
python3 wraphp3r.py "https://target.tld/index.php?page=home" page

# verbose smart test
python3 wraphp3r.py -v --smart "http://example.com/image" id --no-validation

# escalate LFI to RCE
python3 wraphp3r.py "https://target.tld/?page=x" page --rce-command "id"

# authenticated + crawl
python3 wraphp3r.py "https://target.tld/" --crawl \
  --login-url "https://target.tld/login" \
  --login-user alice --login-pass s3cret
</code></pre>

**Note:** Please consider using `-v` flag frequently. Script generates ~50k tests in one run. 

<h2>Documentation</h2>

<ul>
  <li>Full flag reference, internals and workflows: <a href="USAGE.md"><code>USAGE.md</code></a></li>
  <li>Help: <code>python3 wraphp3r.py -h</code></li>
</ul>

<h2>Output</h2>

<p>With <code>-v</code>, live results are printed as:</p>

<table>
  <thead>
    <tr>
      <th>payload</th>
      <th>ISSUE_TYPE</th>
      <th>Confidence</th>
      <th>Response Content</th>
    </tr>
  </thead>
</table>


<h2>Disclaimer</h2>

<p>Use only on systems you are authorized to test. Aggressive modes generate thousands of requests and are intended for labs, CTFs and authorized engagements.</p> I do not take responsibility for abuse of the tool to make any damage or harm any oranization. 
