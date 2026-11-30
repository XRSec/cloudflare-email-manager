/**
 * Cloudflare 临时邮箱管理系统 - 主入口文件
 * 模块化重构版本
 */

import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { HTTPException } from 'hono/http-exception';

// 工具和中间件
import { initDebugMode } from './utils/debug';
import { initializeSystemSettings, getSystemConfig } from './services/settings';
import { jwtAuthMiddleware } from './middleware/auth';
// 动态配置生成已移除,前端独立处理配置

// 路由模块
import { api } from './routes/api';
import { createMcpRouter, MCP_DISCOVERY_PATHS } from './routes/mcp';

// 处理器模块
import emailHandler from './handlers/email';
import scheduledHandler from './handlers/scheduled';

// 静态资源服务已完全移除，前端独立处理所有静态资源

import type { Env, ExecutionContext, ScheduledEvent } from './types';

// 创建 Hono 应用
const app = new Hono<{ Bindings: Env }>();
const DISABLE_STATIC_ASSET_CACHE = true;

function applyStaticAssetCacheHeaders(response: Response): Response {
    const newResponse = new Response(response.body, response);

    if (DISABLE_STATIC_ASSET_CACHE) {
        newResponse.headers.set('Cache-Control', 'no-cache, no-store, must-revalidate');
        newResponse.headers.set('Pragma', 'no-cache');
        newResponse.headers.set('Expires', '0');
        return newResponse;
    }

    return newResponse;
}

// 全局 CORS 配置
app.use('*', cors({
    origin: '*',
    allowMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowHeaders: ['Content-Type', 'Authorization', 'Accept', 'Mcp-Session-Id', 'MCP-Protocol-Version'],
}));

const MCP_BYPASS_PATHS = new Set<string>(['/mcp', ...MCP_DISCOVERY_PATHS]);

// 静态资源处理中间件 - 通过 ASSETS 绑定处理
app.use('*', async (c, next) => {
    // 检查是否为静态文件请求
    if (
        c.env.ASSETS &&
        !c.req.path.startsWith('/api/') &&
        !MCP_BYPASS_PATHS.has(c.req.path)
    ) {
        const url = new URL(c.req.raw.url);
        const pathname = url.pathname;

        // 如果是 SPA 路由（没有文件扩展名），重定向到根路径
        if (!pathname.includes('.')) {
            url.pathname = '/';
        }

        // 通过 ASSETS 绑定获取静态资源
        const response = await c.env.ASSETS.fetch(url.toString());

        // 为静态资源设置合适的 Cache-Control 头
        if (response && response.status === 200) {
            return applyStaticAssetCacheHeaders(response);
        }

        return response;
    }

    await next();
});

// 全局缓存头中间件
app.use('*', async (c, next) => {
    await next();

    // 为 API 响应添加缓存头
    const path = c.req.path;

    // 排除需要自定义缓存策略的路径：
    const isAttachment = path.includes('/attachments/');      // 附件下载（长期缓存）
    const isRawEmail = path.includes('/raw');                 // 原始邮件（长期缓存）
    const isEmailDetail = path.match(/^\/api\/emails\/[^\/]+$/) && c.req.method === 'GET'; // 邮件详情（长期缓存）

    if (c.req.path.startsWith('/api/') && !isAttachment && !isRawEmail && !isEmailDetail) {
        // 其他 API：禁用缓存
        c.header('Cache-Control', 'no-cache, no-store, must-revalidate');
        c.header('Pragma', 'no-cache');
        c.header('Expires', '0');
    } else if (isEmailDetail && c.res.status === 200) {
        // 邮件详情：长期缓存（1 年）
        // 邮件内容是不可变的，is_read 状态通过专门的 PATCH 接口更新
        c.header('Cache-Control', 'public, max-age=31536000, immutable');
        c.header('Vary', 'Authorization');
    }
});

// 全局错误处理
app.onError((err: any, c: any) => {
    // HTTPException 是预期的业务错误，静默处理，不打印任何日志
    if (err instanceof HTTPException) {
        // 直接返回响应，不打印堆栈信息
        return err.getResponse();
    }

    // 只有非预期的错误才打印 error 日志（但不打印完整堆栈，避免噪音）
    const errorMessage = err instanceof Error ? err.message : String(err);
    console.error('[ERROR] [系统] 全局错误处理 - 未预期的错误:', errorMessage);

    return c.json({
        success: false,
        error: '服务器内部错误'
    }, 500);
});

// 404 处理
app.notFound((c: any) => {
    return c.json({
        success: false,
        error: '接口不存在'
    }, 404);
});

// 注册统一API路由
app.route('/api', api);

// 注册远程 MCP 端点与站点发现配置
app.route('/', createMcpRouter((req, env, ctx) => app.fetch(req, env, ctx), jwtAuthMiddleware));

/**
 * 生成符合 RFC 822 标准的原始邮件格式
 * 
 * @param from 发件人邮箱
 * @param to 收件人邮箱
 * @param subject 邮件主题
 * @param content 邮件内容
 * @param contentType 内容类型 ('text' | 'html')
 * @returns RFC 822 格式的原始邮件字符串
 * 
 * @description
 * RFC 822 邮件格式说明:
 * 1. 邮件头（Headers）必须包含：From, To, Subject, Date, Message-ID
 * 2. 头部和正文之间必须用空行分隔
 * 3. 每行头部字段格式：字段名: 字段值
 * 4. 日期格式：RFC 2822 格式（如：Mon, 1 Jan 2024 12:00:00 +0000）
 * 5. Message-ID 格式：<唯一标识符@域名>
 */
function generateRFC822RawEmail(
    from: string,
    to: string,
    subject: string,
    content: string,
    contentType: 'text' | 'html' = 'text',
    attachments: Array<{ filename: string; content: ArrayBuffer; contentType: string }> = []
): string {
    const now = new Date();
    const messageId = `<test-${Date.now()}-${Math.random().toString(36).substr(2, 9)}@debug.local>`;

    // 格式化日期为 RFC 2822 格式
    const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    const dayName = days[now.getUTCDay()];
    const monthName = months[now.getUTCMonth()];
    const day = String(now.getUTCDate()).padStart(2, '0');
    const hours = String(now.getUTCHours()).padStart(2, '0');
    const minutes = String(now.getUTCMinutes()).padStart(2, '0');
    const seconds = String(now.getUTCSeconds()).padStart(2, '0');
    const year = now.getUTCFullYear();
    const timezone = '+0000'; // UTC
    const dateStr = `${dayName}, ${day} ${monthName} ${year} ${hours}:${minutes}:${seconds} ${timezone}`;

    // 如果没有附件，使用简单格式
    if (attachments.length === 0) {
        const headers = [
            `From: ${from}`,
            `To: ${to}`,
            `Subject: ${subject || '测试邮件'}`,
            `Date: ${dateStr}`,
            `Message-ID: ${messageId}`,
            `MIME-Version: 1.0`,
            `Content-Type: ${contentType === 'html' ? 'text/html' : 'text/plain'}; charset=UTF-8`,
            `Content-Transfer-Encoding: 8bit`
        ];
        return headers.join('\r\n') + '\r\n\r\n' + content;
    }

    // 有附件时使用 multipart/mixed 格式
    const boundary = `----=_Part_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;

    const headers = [
        `From: ${from}`,
        `To: ${to}`,
        `Subject: ${subject || '测试邮件'}`,
        `Date: ${dateStr}`,
        `Message-ID: ${messageId}`,
        `MIME-Version: 1.0`,
        `Content-Type: multipart/mixed; boundary="${boundary}"`
    ];

    // 构建 multipart body - 符合 RFC 2046 标准
    const parts: string[] = [];

    // 前导文本（在第一个边界之前）
    const preamble = 'This is a multi-part message in MIME format.\r\n';

    // 添加正文部分（确保内容不为空）
    const actualContent = content || '(邮件正文为空)';
    let textPart = `--${boundary}\r\n`;
    textPart += `Content-Type: ${contentType === 'html' ? 'text/html' : 'text/plain'}; charset=UTF-8\r\n`;
    textPart += `Content-Transfer-Encoding: 8bit\r\n`;
    textPart += `\r\n`;
    textPart += actualContent + '\r\n';
    parts.push(textPart);

    // 添加附件
    for (const attachment of attachments) {
        let attPart = `--${boundary}\r\n`;
        attPart += `Content-Type: ${attachment.contentType}\r\n`;
        attPart += `Content-Transfer-Encoding: base64\r\n`;

        // 根据 RFC 2183，Content-Disposition 的 filename 参数应该用引号包裹
        // 如果文件名包含引号，需要转义，但通常文件名不包含引号
        // 确保明确指定为 attachment（不是 inline），避免被识别为内嵌图片
        attPart += `Content-Disposition: attachment; filename="${attachment.filename}"\r\n`;
        attPart += `\r\n`;

        // 将 ArrayBuffer 转换为 base64
        // 使用更可靠的方法：直接从 Uint8Array 生成 base64
        const bytes = new Uint8Array(attachment.content);
        let binary = '';
        for (let i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        const base64 = btoa(binary);

        // 每76个字符换行（RFC 2045 规定）
        const base64WithLineBreaks = base64.match(/.{1,76}/g)?.join('\r\n') || base64;
        attPart += base64WithLineBreaks + '\r\n';

        parts.push(attPart);
    }

    // 结束边界
    const epilogue = `--${boundary}--\r\n`;

    // 组装完整邮件
    return headers.join('\r\n') + '\r\n\r\n' + preamble + parts.join('') + epilogue;
}

// 静态资源路由 - 通过 ASSETS 绑定处理所有前端资源
app.get('*', async (c: any) => {
    const path = c.req.path;

    // 如果是API路径，跳过静态资源处理
    if (path.startsWith('/api/')) {
        return c.notFound();
    }

    // 通过 ASSETS 绑定获取静态资源
    if (c.env.ASSETS) {
        const url = new URL(c.req.raw.url);
        const pathname = url.pathname;

        // 如果是 SPA 路由（没有文件扩展名），重定向到根路径
        if (!pathname.includes('.')) {
            url.pathname = '/';
        }

        const response = await c.env.ASSETS.fetch(url.toString());

        // 为静态资源设置合适的 Cache-Control 头
        if (response && response.status === 200) {
            return applyStaticAssetCacheHeaders(response);
        }

        return response;
    }

    // 如果没有 ASSETS 绑定，返回404
    return c.text('前端资源不可用', 404);
});

/**
 * Workers 主要导出对象
 */
export default {
    /**
     * HTTP 请求处理
     */
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
        // 初始化调试模式
        await initDebugMode(env);

        // 初始化系统设置
        try {
            await initializeSystemSettings(env.DB);
        } catch (error) {
            const { errorLog } = await import('./utils/debug');
            errorLog('系统初始化', '初始化系统设置失败:', error);
        }

        return app.fetch(request, env, ctx);
    },

    /**
     * 邮件处理
     */
    async email(message: any, env: Env, ctx: ExecutionContext): Promise<void> {
        const { debugLog, infoLog } = await import('./utils/debug');

        infoLog('邮件接收', '========== Cloudflare Email Routing 入口 ==========');
        infoLog('邮件接收', '时间: ' + new Date().toISOString());

        // 打印 Cloudflare Email 事件信息
        if (message) {
            debugLog('邮件接收', '基本信息:');
            debugLog('邮件接收', '  - rcptTo (收件人):', message.to || message.rcptTo);
            debugLog('邮件接收', '  - mailFrom (发件人):', message.from || message.mailFrom);
            debugLog('邮件接收', '  - rawSize (原始大小):', message.rawSize || '未知');

            // 尝试获取 requestId（可能在 ctx 或其他地方）
            const requestId = (ctx as any)?.requestId || (message as any)?.requestId || '未知';
            debugLog('邮件接收', '  - requestId:', requestId);

            // 打印消息对象的所有键，方便调试
            debugLog('邮件接收', '  - message 对象键:', Object.keys(message));
            debugLog('邮件接收', '  - message.from:', message.from);
            debugLog('邮件接收', '  - message.to:', message.to);

            // 检查是否有额外的元数据
            if ((message as any).$metadata) {
                debugLog('邮件接收', '  - $metadata:', JSON.stringify((message as any).$metadata));
            }
            if ((message as any).$workers) {
                debugLog('邮件接收', '  - $workers.event:', JSON.stringify((message as any).$workers?.event));
            }
        }

        debugLog('邮件接收', '环境变量检查:');
        debugLog('邮件接收', '- DB 存在:', !!env.DB);
        debugLog('邮件接收', '- R2 存在:', !!env.R2);
        debugLog('邮件接收', '==================================================');

        await initDebugMode(env);
        await initializeSystemSettings(env.DB);
        await emailHandler.email(message, env, ctx);
    },

    /**
     * 定时任务处理
     */
    async scheduled(event: ScheduledEvent, env: Env, ctx: ExecutionContext): Promise<void> {
        await initDebugMode(env);
        await scheduledHandler.scheduled(event, env, ctx);
    }
};
