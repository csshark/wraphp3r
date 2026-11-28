# wraphp3r
<img src=wraphp3r.png>
Simple and powerful tool for testing LFI (Local File Inclusion) vulnerabilities via PHP wrappers.

## Description

Quick scanner that tests URLs for LFI vulnerabilities using comprehensive techniques:
- PHP Version detection to use perfect payload
- LFI/RFI known CVES
- PHP filter wrappers (base64, iconv, zlib, rot13, etc.)
- Path traversal payloads with various encoding bypasses
- Data wrappers for RCE testing
- Expect wrappers for command execution
- RFI payloads for remote file inclusion
- Support for self-signed certificates and proxy

## Clone Repo
</div><p><sub><sub>install requests python package!</sub></sub></p>

```bash
git clone https://github.com/csshark/wraphp3r.git
```
To get information about how to use the tool use:
```bash
python3 wraphp3r.py -h
```

## Example usage:
<pre><code>python3 wraphp3r.py -v --smart "http://example.com/image" id --no-validation</code></pre>
This will produce <code>/image?id={payload}</code> smart tests.

### Output
When you decide to use `-v` flag live results will be listed in format as follows:
| payload | ISSUE_TYPE | Confidence | Response Content |
|-----------|-----------|-----------|-----------|

