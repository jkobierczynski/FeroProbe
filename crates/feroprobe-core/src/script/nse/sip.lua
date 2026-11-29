-- NSE compatibility layer: the `sip` module, the Session Initiation
-- Protocol (RFC 3261) over UDP or TCP. Written for FeroProbe from nmap's
-- public API documentation and RFC 3261; not from nselib.
-- GPL-3.0-or-later, like FeroProbe.
--
-- OPTIONS requests only: a server's capabilities (the Allow header and
-- the rest of the reply). REGISTER (logins and the user enumeration that
-- rides on them) and INVITE (calls, which ring phones) fail before
-- anything is sent, as logins stay unbuilt in the compatibility layer
-- (maintainer's choice for ldap, 2026-11-26) and a call is not a scan.
-- Requests carry User-Agent "FeroProbe NSE" (IDS rules 9100044 UDP,
-- 9100045 TCP) unless a script sets its own.
local fero = ...
local nmap = require "nmap"
local stdnse = require "stdnse"

local sip = {}

local USER_AGENT = "FeroProbe NSE"
local NOT_SUPPORTED = "SIP logins and calls are not supported by FeroProbe (OPTIONS only)"
local MAX_MESSAGE = 64 * 1024
local CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

sip.Method = {
  ACK = "ACK", BYE = "BYE", CANCEL = "CANCEL", INFO = "INFO", INVITE = "INVITE",
  MESSAGE = "MESSAGE", NOTIFY = "NOTIFY", OPTIONS = "OPTIONS", PRACK = "PRACK",
  PUBLISH = "PUBLISH", REFER = "REFER", REGISTER = "REGISTER", SUBSCRIBE = "SUBSCRIBE",
  UPDATE = "UPDATE",
}

-- Response codes by name (RFC 3261 21).
sip.Error = {
  TRYING = 100, RING = 180, SESSION_PROGRESS = 183, OK = 200,
  BAD_REQUEST = 400, UNAUTHORIZED = 401, FORBIDDEN = 403, NOT_FOUND = 404,
  NOT_ALLOWED = 405, PROXY_AUTH_REQUIRED = 407, TIMEOUT = 408, UNAVAILABLE = 480,
  BUSY = 486, SERVER_ERROR = 500, DECLINE = 603,
}

local function random(n)
  return stdnse.generate_random_string(n, CHARS)
end

---------------------------------------------------------------------------
-- SessionData: who the requests come from.

sip.SessionData = {}
sip.SessionData.__index = sip.SessionData

---
-- SessionData:new([o]): user name "user", display name "FeroProbe NSE".
function sip.SessionData:new(o)
  o = o or {}
  o.user = o.user or "user"
  o.name = o.name or USER_AGENT
  return setmetatable(o, self)
end

for _, f in ipairs({ { "Username", "user" }, { "Password", "password" }, { "Domain", "domain" },
  { "Name", "name" }, { "Server", "server" }, { "Port", "port" }, { "Client", "client" } }) do
  sip.SessionData["set" .. f[1]] = function(self, v) self[f[2]] = v end
  sip.SessionData["get" .. f[1]] = function(self) return self[f[2]] end
end

---------------------------------------------------------------------------
-- Request.

sip.Request = {}
sip.Request.__index = sip.Request

---
-- Request:new(method[, proto]): a request of method (sip.Method) over
-- proto ("UDP" or "TCP").
function sip.Request:new(method, proto)
  return setmetatable({
    method = method, proto = (proto or "UDP"):upper(), cseq = 1234,
    ua = USER_AGENT, headers = {}, content = nil, forwards = 70,
  }, self)
end

function sip.Request:setUri(uri) self.uri = uri end
function sip.Request:setSessionData(data) self.sessdata = data end
function sip.Request:setUA(ua) self.ua = ua end
function sip.Request:setCallId(id) self.callid = id end
function sip.Request:setCseq(n) self.cseq = tonumber(n) or self.cseq end
function sip.Request:setForwards(n) self.forwards = tonumber(n) or self.forwards end
function sip.Request:setExpires(n) self.expires = tonumber(n) end
function sip.Request:setContent(c) self.content = c end
function sip.Request:setContentType(t) self.ctype = t end
function sip.Request:setAllow(methods) self.allow = methods end
function sip.Request:addHeader(name, value) self.headers[#self.headers + 1] = { name, value } end
function sip.Request:setProxyAuth(auth) self.auth = auth end
function sip.Request:setWWWAuth(auth) self.auth = auth end

local function clean(v)
  return (tostring(v or ""):gsub("[\r\n]", ""))
end

-- The request as text, or nil and an error.
function sip.Request:__tostring()
  local d = self.sessdata or sip.SessionData:new()
  local server = clean(d.server or "")
  local client = clean(d.client or "127.0.0.1")
  local domain = clean(d.domain or server)
  local user = clean(d.user)
  local name = clean(d.name)
  local uri = clean(self.uri or ("sip:" .. server))
  local lines = {
    ("%s %s SIP/2.0"):format(self.method, uri),
    ("Via: SIP/2.0/%s %s;rport;branch=z9hG4bK%s"):format(self.proto, client, random(24)),
    ("Max-Forwards: %d"):format(self.forwards),
    ('From: "%s" <sip:%s@%s>;tag=%s'):format(name, user, domain, self.tag or random(20)),
    ('To: "%s" <sip:%s@%s>'):format(name, user, domain),
    ("Call-ID: %s"):format(clean(self.callid or random(40))),
    ("CSeq: %d %s"):format(self.cseq, self.method),
    ("User-Agent: %s"):format(clean(self.ua)),
    ('Contact: "%s" <sip:%s@%s>'):format(name, user, client),
  }
  if self.expires then lines[#lines + 1] = ("Expires: %d"):format(self.expires) end
  if self.allow then lines[#lines + 1] = "Allow: " .. clean(self.allow) end
  for _, h in ipairs(self.headers) do lines[#lines + 1] = clean(h[1]) .. ": " .. clean(h[2]) end
  if self.content then
    lines[#lines + 1] = "Content-Type: " .. clean(self.ctype or "application/sdp")
  else
    lines[#lines + 1] = "Accept: application/sdp"
  end
  lines[#lines + 1] = ("Content-Length: %d"):format(#(self.content or ""))
  return table.concat(lines, "\r\n") .. "\r\n\r\n" .. (self.content or "")
end

---------------------------------------------------------------------------
-- Response.

sip.Response = {}
sip.Response.__index = sip.Response

---
-- Response:new(text): the parsed response (status line, headers, body).
function sip.Response:new(text)
  local o = setmetatable({ raw = text or "", headers = {}, order = {} }, self)
  local head, body = o.raw:match("^(.-)\r?\n\r?\n(.*)$")
  head = head or o.raw
  o.body = body or ""
  local first = true
  for line in head:gmatch("[^\r\n]+") do
    if first then
      o.version, o.code, o.message = line:match("^(SIP/%d+%.%d+)%s+(%d+)%s*(.*)$")
      o.code = tonumber(o.code)
      first = false
    else
      local k, v = line:match("^([^:]+):%s*(.-)%s*$")
      if k then
        k = k:lower()
        if o.headers[k] then
          o.headers[k] = o.headers[k] .. ", " .. v
        else
          o.headers[k] = v
          o.order[#o.order + 1] = k
        end
      end
    end
  end
  return o
end

function sip.Response:getErrorCode() return self.code end
function sip.Response:getMessage() return self.message end
function sip.Response:getVersion() return self.version end
function sip.Response:getBody() return self.body end
function sip.Response:getHeaders() return self.headers end
function sip.Response:getRaw() return self.raw end

---
-- Response:getHeader(name): a header's value (names without case;
-- repeated headers joined with ", "), or nil.
function sip.Response:getHeader(name)
  return self.headers[tostring(name):lower()]
end

---------------------------------------------------------------------------
-- Session.

sip.Session = {}
sip.Session.__index = sip.Session

---
-- Session:new(host, port[, sessdata[, options]]): a session to the SIP
-- server; options.timeout in ms (default 5000).
function sip.Session:new(host, port, sessdata, options)
  options = options or {}
  local proto = type(port) == "table" and port.protocol or "udp"
  sessdata = sessdata or sip.SessionData:new()
  sessdata.server = sessdata.server or (type(host) == "table" and host.ip or host)
  return setmetatable({
    host = host, port = port, proto = proto, sessdata = sessdata,
    timeout = tonumber(options.timeout) or 5000, cseq = 1234,
  }, self)
end

---
-- Session:connect(): true, or false and an error.
function sip.Session:connect()
  self.socket = nmap.new_socket(self.proto)
  self.socket:set_timeout(self.timeout)
  local ok, err = self.socket:connect(self.host, self.port, self.proto)
  if not ok then return false, err end
  local okinfo, lhost, lport = self.socket:get_info()
  if okinfo and lhost then
    self.sessdata.client = lport and ("%s:%d"):format(lhost, lport) or lhost
    if lhost:find(":", 1, true) then self.sessdata.client = ("[%s]:%d"):format(lhost, lport or 0) end
  end
  return true
end

---
-- Session:close(): closes the connection.
function sip.Session:close()
  if self.socket then self.socket:close() end
  self.socket = nil
  return true
end

-- One whole message from the connection, or nil and an error.
function sip.Session:read_message()
  if self.proto == "udp" then
    local ok, data = self.socket:receive()
    if not ok then return nil, data end
    return data
  end
  local buf = self.buf or ""
  while not buf:find("\r\n\r\n", 1, true) do
    if #buf > MAX_MESSAGE then return nil, "SIP reply too large" end
    local ok, data = self.socket:receive()
    if not ok then return nil, data end
    buf = buf .. data
  end
  local hend = buf:find("\r\n\r\n", 1, true) + 3
  local len = tonumber(buf:sub(1, hend):lower():match("\ncontent%-length:%s*(%d+)")
    or buf:sub(1, hend):match("\nl:%s*(%d+)")) or 0
  if len > MAX_MESSAGE then return nil, "SIP reply too large" end
  while #buf < hend + len do
    local ok, data = self.socket:receive()
    if not ok then return nil, data end
    buf = buf .. data
  end
  self.buf = buf:sub(hend + len + 1)
  return buf:sub(1, hend + len)
end

---
-- Session:exch(request): sends an OPTIONS request and returns true and
-- the final response (provisional 1xx ones are skipped), or false and an
-- error. Any other method fails before anything is sent.
function sip.Session:exch(request)
  if not self.socket then return false, "Not connected" end
  if request.method ~= sip.Method.OPTIONS then return false, NOT_SUPPORTED end
  request.proto = self.proto:upper()
  request.sessdata = request.sessdata or self.sessdata
  local ok, err = self.socket:send(tostring(request))
  if not ok then return false, err end
  for _ = 1, 8 do
    local data
    data, err = self:read_message()
    if not data then return false, err end
    local r = sip.Response:new(data)
    if r.code and r.code >= 200 then return true, r end
    if not r.code then return false, "Not a SIP response" end
  end
  return false, "No final SIP response"
end

---
-- Session:options(): an OPTIONS request to the server; true and the
-- response, or false and an error.
function sip.Session:options()
  local req = sip.Request:new(sip.Method.OPTIONS, self.proto)
  req:setUri("sip:" .. tostring(self.sessdata:getServer()))
  req:setSessionData(self.sessdata)
  self.cseq = self.cseq + 1
  req:setCseq(self.cseq)
  return self:exch(req)
end

---
-- Session:register(), Session:invite(uri): fail before sending, as
-- logins and calls are not built.
function sip.Session:register() return false, NOT_SUPPORTED end
function sip.Session:invite() return false, NOT_SUPPORTED end

---------------------------------------------------------------------------
-- Helper.

sip.Helper = {}
sip.Helper.__index = sip.Helper

---
-- Helper:new(host, port[, options]): a session with options (timeout,
-- expires).
function sip.Helper:new(host, port, options)
  local o = setmetatable({ options = options or {} }, self)
  o.sessdata = sip.SessionData:new()
  o.session = sip.Session:new(host, port, o.sessdata, o.options)
  return o
end

function sip.Helper:connect() return self.session:connect() end
function sip.Helper:close() return self.session:close() end
function sip.Helper:options() return self.session:options() end

---
-- Helper:setCredentials(user, pass): kept, never sent.
function sip.Helper:setCredentials(user, pass)
  self.sessdata:setUsername(user)
  self.sessdata:setPassword(pass)
end

function sip.Helper:register() return false, NOT_SUPPORTED end
function sip.Helper:invite() return false, NOT_SUPPORTED end

return sip
