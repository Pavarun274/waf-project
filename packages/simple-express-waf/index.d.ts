import type { RequestHandler, Request, Response } from 'express';

declare namespace waf {
    type ThreatType = 'SQL_INJECTION' | 'XSS' | 'PATH_TRAVERSAL';

    interface Threat {
        type: ThreatType;
        ruleId: string;
        payload: string;
    }

    /** What waf() tells onBlock, log and LINE about a blocked (or, in monitor mode, detected) request. */
    interface WafEvent {
        type: ThreatType | 'RATE_LIMIT';
        ruleId: string;
        /** Where the attack was found: path, query, body, files, header:<name>, or rate. */
        source: string;
        payload: string;
        ip: string;
        method: string;
        path: string;
        userAgent: string;
        /** false in monitor mode. */
        blocked: boolean;
        time: Date;
    }

    interface LineOptions {
        /** Channel access token (long-lived) from the LINE Developers console. */
        channelAccessToken: string;
        /** Your LINE user ID, or a group ID the bot has joined. */
        to: string;
        /** At most one alert per IP + attack type in this many seconds. Default 60. */
        cooldownSec?: number;
        /** At most this many alerts per day, 0 = no limit. Default 0. */
        dailyLimit?: number;
        /** Default 'Asia/Bangkok'. */
        timeZone?: string;
        formatMessage?: (event: WafEvent) => string;
    }

    interface RateLimitOptions {
        /** Requests allowed per IP per window. Default 100, 0 = off. */
        max?: number;
        /** Window length in seconds. Default 60. */
        windowSec?: number;
        /** Requests for which this returns true are not counted. */
        skip?: (req: Request) => boolean;
    }

    interface MultipartLimits {
        fieldNameSize?: number;
        fieldSize?: number;
        fields?: number;
        files?: number;
        fileSize?: number;
        parts?: number;
        headerPairs?: number;
    }

    interface WafOptions {
        /** 'block' (default) answers 403 / 429; 'monitor' only reports. */
        mode?: 'block' | 'monitor';
        /** Per-IP rate limit, or false to turn it off. Default { max: 100, windowSec: 60 }. */
        rateLimit?: RateLimitOptions | false;
        /** Send an alert to LINE for each blocked request. */
        line?: LineOptions;
        /** Called for each blocked request, e.g. to save it to a database. Errors are only printed. */
        onBlock?: (event: WafEvent, req: Request) => void | Promise<void>;
        /** Print one line per blocked request (default), false for none, or your own function. */
        log?: boolean | ((event: WafEvent) => void);
        /** Header set by your proxy with the visitor's IP, e.g. 'true-client-ip' behind Cloudflare. */
        clientIpHeader?: string;
        /** Parse JSON, form and multipart bodies so they can be checked. Default true. */
        parseBody?: boolean;
        /** Largest JSON / form body. Default '100kb'. */
        bodyLimit?: string | number;
        /** Multipart limits, or false to leave multipart bodies (file uploads) to your app. */
        multipart?: MultipartLimits | boolean;
        /** Headers to check. */
        inspectHeaders?: string[];
        /** Requests for which this returns true skip the WAF entirely. */
        skip?: (req: Request) => boolean;
        /** Send your own reply for a blocked request. Default: 403 JSON. */
        blockResponse?: (req: Request, res: Response, event: WafEvent) => void;
    }

    interface Rule {
        id: string;
        type: ThreatType;
        pattern: RegExp;
        extraVariants?: string[];
    }

    const waf: typeof import('.');
    function inspect(value: unknown): Threat | null;
    function inspectValue(value: unknown): Threat | null;
    function inspectString(value: string | null | undefined): Threat | null;
    function findThreat(req: Request, options?: { inspectHeaders?: string[] }): (Threat & { source: string }) | null;
    function getClientIp(req: Request, header?: string): string;
    function createRateLimiter(options?: {
        max?: number;
        windowMs?: number;
        skip?: (req: Request) => boolean;
        getIp?: (req: Request) => string;
        onLimit?: (event: WafEvent, req: Request) => void;
        enforce?: boolean;
        now?: () => number;
    }): RequestHandler;
    function createMultipartParser(limits?: MultipartLimits): RequestHandler;
    function createLineNotifier(options: LineOptions): ((event: WafEvent) => Promise<{ sent: boolean; reason?: string }>) & {
        configured(): boolean;
    };
    function buildAlertText(event: WafEvent, options?: { timeZone?: string }): string;
    const rules: Rule[];
    const SQL_INJECTION: 'SQL_INJECTION';
    const XSS: 'XSS';
    const PATH_TRAVERSAL: 'PATH_TRAVERSAL';
    const DEFAULT_INSPECTED_HEADERS: string[];
}

declare function waf(options?: waf.WafOptions): RequestHandler;

export = waf;
