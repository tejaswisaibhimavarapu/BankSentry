"""Access KLIPY's catalog with a server-side key."""

import hashlib
import hmac
import json
import re
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

PAGE_SIZE = 4
MAX_RESPONSE = 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_catalog(url):
    request = Request(url, headers={"Accept": "application/json"})
    with build_opener(NoRedirect()).open(request, timeout=5) as response:
        data = response.read(MAX_RESPONSE + 1)
    if len(data) > MAX_RESPONSE:
        raise ValueError("Provider response exceeds its size limit.")
    return json.loads(data)


def gif_rendition(item, sizes):
    files = item.get("file")
    if not isinstance(files, dict):
        return None
    for size in sizes:
        variant = files.get(size)
        gif = variant.get("gif") if isinstance(variant, dict) else None
        url = gif.get("url") if isinstance(gif, dict) else None
        if not isinstance(url, str) or len(url) > 1024 or not url.isascii() or any(ord(char) < 33 for char in url):
            continue
        try:
            parsed = urlsplit(url)
            if (parsed.scheme == "https" and parsed.netloc == "static.klipy.com"
                    and parsed.path.lower().endswith(".gif") and not parsed.fragment):
                return url
        except ValueError:
            continue
    return None


def search(key, account_id, query, offset):
    customer = hmac.new(key.encode(), account_id.encode(), hashlib.sha256).hexdigest()[:32]
    params = {"customer_id": customer, "page": offset // PAGE_SIZE + 1, "per_page": PAGE_SIZE,
              "format_filter": "gif", "content_filter": "high"}
    endpoint = "trending"
    if query:
        endpoint = "search"
        params["q"] = query
    response = read_catalog(f"https://api.klipy.com/api/v1/{quote(key, safe='')}/gifs/{endpoint}?{urlencode(params)}")
    if not isinstance(response, dict) or response.get("result") is not True:
        raise ValueError("Provider catalog unavailable.")
    page = response.get("data")
    if not isinstance(page, dict) or not isinstance(page.get("data"), list):
        raise ValueError("Malformed provider catalog.")
    items = []
    for item in page["data"][:PAGE_SIZE]:
        if not isinstance(item, dict) or item.get("type", "gif") != "gif":
            continue
        slug = item.get("slug")
        if not isinstance(slug, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}", slug):
            continue
        url = gif_rendition(item, ("md", "sm", "hd"))
        if not url:
            continue
        title = item.get("title")
        items.append({"file": slug + ".gif", "name": title.strip()[:100] if isinstance(title, str) and title.strip() else "KLIPY GIF",
                      "preview_url": gif_rendition(item, ("sm", "xs")) or url,
                      "url": url, "attribution": "Powered by KLIPY", "provider": "klipy"})
    next_offset = offset + PAGE_SIZE if page.get("has_next") is True and offset + PAGE_SIZE <= 250 else None
    return items, next_offset
