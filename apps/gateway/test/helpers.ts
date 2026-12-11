/** A browser stand-in with a cookie jar that never follows redirects. */
export class Client {
    cookies = new Map<string, string>();
    readonly base: string;
    constructor(base: string) {
        this.base = base;
    }

    async request(urlPath: string, init: RequestInit & { form?: Record<string, string> } = {}) {
        const headers = new Headers(init.headers);
        if (this.cookies.size) headers.set("cookie", [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; "));
        let body = init.body;
        if (init.form) {
            headers.set("content-type", "application/x-www-form-urlencoded");
            body = new URLSearchParams(init.form).toString();
        }
        const res = await fetch(this.base + urlPath, { ...init, headers, body, redirect: "manual" });
        for (const cookie of res.headers.getSetCookie()) {
            const [pair, ...attrs] = cookie.split(";");
            const [name, value] = [pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1)];
            const expired = attrs.some((a) => /expires=thu, 01 jan 1970/i.test(a.trim()) || /max-age=0/i.test(a.trim()));
            if (expired || value === "") this.cookies.delete(name);
            else this.cookies.set(name, value);
        }
        return res;
    }

    get(urlPath: string, accept = "text/html") {
        return this.request(urlPath, { headers: { accept } });
    }

    /** Opens a page, reads its form token, then posts the form with it. */
    async submit(pagePath: string, action: string, form: Record<string, string>) {
        const page = await (await this.get(pagePath)).text();
        const csrf = /name="_csrf" value="([^"]+)"/.exec(page)?.[1] ?? "";
        return this.request(action, { method: "POST", form: { _csrf: csrf, ...form } });
    }
}
