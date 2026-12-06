// SPDX-License-Identifier: GPL-2.0-only

package render

// dnsdistConfTemplate is the static dnsdist.conf of R-DNS-1 to R-DNS-4; %(name)s marks a value, %% a literal percent sign.
// The Lua in it is golden content and stays byte for byte.
// R-DNS-11 (dmzReload builds a new table and swaps it in one assignment), R-DNS-12 (the per-query order), R-DNS-13 (NODATA), R-DNS-14 (policy local and only): the Lua below
const dnsdistConfBody = `-- dmzd - do not edit.
-- dnsdist is the only daemon clients talk to; Knot Resolver (127.0.0.1:5301) is its private backend.
-- The data (zones, names, routes) is in %(data)s and is re-read by dmzReload(): no restart for a change.

addLocal("0.0.0.0:53")
setUDPTimeout(10)                      -- a cold DNSSEC recursion takes seconds: do not drop the query at the 2 s default
%(local6)ssetServFailWhenNoServer(true)    -- a down pool is an immediate SERVFAIL, not a client that waits for its own timeout
setACL({"127.0.0.0/8", "::1/128"})    -- loopback only until the first dmzReload() sets the zones (Q-DNS-3)
setConsoleACL({"127.0.0.1/32"})
local kf = io.open("%(key)s")
if kf then
  setKey(kf:read("*l"))
  kf:close()
  controlSocket("%(console)s")
end

%(servers)s
local QTYPE = {[1]="A", [2]="NS", [5]="CNAME", [6]="SOA", [12]="PTR", [15]="MX", [16]="TXT", [28]="AAAA", [33]="SRV",
               [43]="DS", [48]="DNSKEY", [64]="SVCB", [65]="HTTPS", [255]="ANY"}
local RCODE = {[0]="NOERROR", [1]="FORMERR", [2]="SERVFAIL", [3]="NXDOMAIN", [4]="NOTIMP", [5]="REFUSED"}
local function qtname(t) return QTYPE[t] or ("TYPE" .. t) end
local function rcname(r) return RCODE[r] or ("RCODE" .. r) end

dmz = {st = {zones = {}, hosts = {}, ptr = {}, routes = {}, smn = newSuffixMatchNode(), ldom = newSuffixMatchNode(),
             lnames = {}}, servers = {}}

local function reverse4(a)
  local p = {}
  for o in a:gmatch("%%d+") do table.insert(p, 1, o) end
  return table.concat(p, ".") .. ".in-addr.arpa."
end

local function addr(a, port)
  if a:find(":", 1, true) then return "[" .. a .. "]:" .. port end
  return a .. ":" .. port
end

-- Re-read the data and swap it in one step; a bad file leaves the table that is in force.
function dmzReload()
  local ok, o = pcall(dofile, "%(data)s")
  if not ok then return "error: " .. tostring(o) end
  local st = {zones = {}, hosts = {}, ptr = {}, routes = {}, smn = newSuffixMatchNode(), ldom = newSuffixMatchNode(),
              lnames = {}}
  local acl = {"127.0.0.0/8", "::1/128"}
  for _, z in ipairs(o.zones) do
    local g = newNMG()
    for _, n in ipairs(z.nets) do g:addMask(n); acl[#acl + 1] = n end
    st.zones[#st.zones + 1] = {name = z.name, nmg = g, policy = z.policy, log = z.log}
  end
  setACL(acl)
  for n, h in pairs(o.hosts) do st.hosts[n] = h end
  for n, t in pairs(o.ptr) do st.ptr[n] = t end
  local lzones = {}
  for _, d in ipairs(o.lease_domains) do st.ldom:add(d.domain); lzones[d.domain] = d.zone end
  -- names registered from DHCP leases (dns-leases.lua): only under a zone that registers, never over a configured name
  local nlease, nignored = 0, 0
  local lok, l = pcall(dofile, "%(leases)s")
  if lok and type(l) == "table" and type(l.hosts) == "table" then
    for n, e in pairs(l.hosts) do
      n = n:lower()
      if st.ldom:check(newDNSName(n)) and not st.hosts[n] then
        st.hosts[n] = {a = e.a or {}, aaaa = e.aaaa or {}, only = {}}
        for _, a in ipairs(e.a or {}) do
          local p = reverse4(a)
          if not st.ptr[p] then st.ptr[p] = n end
        end
        nlease = nlease + 1
      else
        nignored = nignored + 1
      end
    end
  end
  -- zone routes; the servers of a forwarded zone are pools made here, so a new route needs no restart either
  local want = {}
  for _, r in ipairs(o.routes) do
    st.smn:add(r.zone)
    r.only_set = {}
    for _, z in ipairs(r.only) do r.only_set[z] = true end
    st.routes[r.zone] = r
    if r.forward then
      r.pool = "z:" .. r.zone
      for _, s in ipairs(r.forward) do want[r.pool .. "|" .. s] = {pool = r.pool, address = s, zone = r.zone, source = r.source} end
    end
  end
  for k, w in pairs(want) do
    if not dmz.servers[k] then
      local spec = {address = addr(w.address, 53), pool = w.pool, name = k, checkName = w.zone,
                    checkType = "SOA", checkInterval = 2, checkTimeout = 1500, maxCheckFailures = 2}
      if w.source then spec.source = w.source end
      dmz.servers[k] = newServer(spec)
    end
  end
  for k, s in pairs(dmz.servers) do
    if not want[k] then rmServer(s); dmz.servers[k] = nil end
  end
  for n, h in pairs(st.hosts) do
    h.only_set = {}
    for _, z in ipairs(h.only) do h.only_set[z] = true end
  end
  st.lzones = lzones
  dmz.st = st
  local nh = 0
  for _ in pairs(st.hosts) do nh = nh + 1 end
  return string.format("reloaded: %%d names (%%d from leases, %%d lease names ignored), %%d routes", nh, nlease, nignored, #o.routes)
end

local function visible(set, zone)
  if next(set) == nil or zone == nil then return true end
  return set[zone.name] == true
end

local function nodata(dq)
  dq.dh:setQR(true)
  dq.dh:setRA(true)
  return DNSAction.HeaderModify
end

local function pool_up(name)
  for _, s in ipairs(getPool(name):getServers()) do
    if s:isUp() then return true end
  end
  return false
end

local function action(dq)
  local st = dmz.st
  local zone
  for _, z in ipairs(st.zones) do
    if z.nmg:match(dq.remoteaddr) then zone = z; break end
  end
  local qn = dq.qname:toString():lower()
  local qt = dq.qtype
  local function say(rc)
    if zone and zone.log then
      infolog(string.format("client=%%s qname=%%s qtype=%%s rcode=%%s", dq.remoteaddr:toString(), (qn:gsub("%%.$", "")), qtname(qt), rcname(rc)))
    end
  end
  local h = st.hosts[qn]
  if h and visible(h.only_set, zone) then
    if qt == DNSQType.A and #h.a > 0 then say(0); return DNSAction.Spoof, table.concat(h.a, ",") end
    if qt == DNSQType.AAAA and #h.aaaa > 0 then say(0); return DNSAction.Spoof, table.concat(h.aaaa, ",") end
    say(0)
    return nodata(dq)
  end
  if qt == DNSQType.PTR and st.ptr[qn] then
    say(0)
    return DNSAction.SpoofRaw, newDNSName(st.ptr[qn]):toDNSString()
  end
  local m = st.smn:getBestMatch(dq.qname)
  local r = m and st.routes[m:toString()]
  if r and visible(r.only_set, zone) then
    if r.action == "nxdomain" then say(3); return DNSAction.Nxdomain end
    if r.action == "refuse" then say(5); return DNSAction.Refused end
    if r.action == "address" then
      if qt == DNSQType.A and not r.address:find(":", 1, true) then say(0); return DNSAction.Spoof, r.address end
      if qt == DNSQType.AAAA and r.address:find(":", 1, true) then say(0); return DNSAction.Spoof, r.address end
      say(0)
      return nodata(dq)
    end
    if zone and zone.log then dq:setTag("dmzlog", "1") end
    if r.on_failure == "recurse" and not pool_up(r.pool) then return DNSAction.Pool, "rec" end
    return DNSAction.Pool, r.pool
  end
  -- a zone that registers lease names is answered by the box: a name that is not registered does not exist
  if st.ldom:check(dq.qname) then
    say(3)
    return DNSAction.Nxdomain
  end
  if zone and zone.policy == "local" then say(5); return DNSAction.Refused end
  if zone and zone.log then dq:setTag("dmzlog", "1") end
  return DNSAction.Pool, "rec"
end

addAction(AllRule(), LuaAction(action), {name = "dmz"})
addResponseAction(AllRule(), LuaResponseAction(function(dr)
  if dr:getTag("dmzlog") == "1" then
    infolog(string.format("client=%%s qname=%%s qtype=%%s rcode=%%s", dr.remoteaddr:toString(),
                          (dr.qname:toString():lower():gsub("%%.$", "")), qtname(dr.qtype), rcname(dr.rcode)))
  end
  return DNSResponseAction.None
end), {name = "dmz-log"})

`

// dnsdistConfTail is the last step of the file: the first load.
const dnsdistConfTail = `local rc = dmzReload()
if rc:sub(1, 5) == "error" then warnlog("dmz: " .. rc) end
`

// dnsdistConfTemplate is the whole file: body and tail, byte for byte what the formula renders.
const dnsdistConfTemplate = dnsdistConfBody + dnsdistConfTail

// dnsdistLiveLua is added between body and tail when lease names are registered (schema v2, Q-DNS-6): dmz-dnsnames pushes the names over the console
// (dmzLeasesBegin, dmzLeasesAdd in chunks, dmzLeasesCommit), so a change is one small console call: no file is written and the whole data file is not
// re-read. dmzReload (an apply) keeps the pushed names. After a dnsdist restart there are none until the daemon pushes again (it is PartOf dnsdist.service).
const dnsdistLiveLua = `-- Lease names pushed by dmz-dnsnames (Q-DNS-6): a full table (dmzLeasesBegin/Add/Commit) or a delta (dmzLeasesPatch).
local dmzReloadBase = dmzReload

local function dmzDelLease(st, n)
  if st.lnames[n] then
    local h = st.hosts[n]
    st.hosts[n] = nil
    st.lnames[n] = nil
    for _, a in ipairs(h and h.a or {}) do
      local p = reverse4(a)
      if st.lptr[p] == n then st.ptr[p] = nil; st.lptr[p] = nil end
    end
  end
end

local function dmzAddLease(st, key, e)
  local n = key:lower()
  if st.ldom:check(newDNSName(n)) and not st.hosts[n] then
    st.hosts[n] = {a = e.a or {}, aaaa = e.aaaa or {}, only = {}, only_set = {}}
    st.lnames[n] = true
    for _, a in ipairs(e.a or {}) do
      local p = reverse4(a)
      if not st.ptr[p] then st.ptr[p] = n; st.lptr[p] = n end
    end
    return true
  end
  return false
end

local function dmzApplyLeases(names)
  local st = dmz.st
  for n in pairs(st.lnames or {}) do st.hosts[n] = nil end
  for p in pairs(st.lptr or {}) do st.ptr[p] = nil end
  st.lnames, st.lptr = {}, {}
  local added, ignored = 0, 0
  for key, e in pairs(names) do
    if dmzAddLease(st, key, e) then added = added + 1 else ignored = ignored + 1 end
  end
  return added, ignored
end

local function dmzCount(t) local c = 0 for _ in pairs(t) do c = c + 1 end return c end

function dmzReload()
  local rc = dmzReloadBase()
  if rc:sub(1, 5) ~= "error" and dmz.live then dmzApplyLeases(dmz.live) end
  return rc
end

function dmzLeasesBegin() dmz.pending = {}; return "pending" end
function dmzLeasesAdd(t) for n, e in pairs(t) do dmz.pending[n] = e end; return "pending" end
function dmzLeasesCommit()
  dmz.live, dmz.pending = dmz.pending or {}, nil
  local a, i = dmzApplyLeases(dmz.live)
  return string.format("reloaded: %%d entries live, %%d lease names, %%d ignored", dmzCount(dmz.live), a, i)
end

-- A delta: puts is {name = {a = {ip}}}, dels a list of names. Only the changed names are touched. Without a full table first it refuses, so the caller pushes the
-- whole table; the answer says how many entries dnsdist holds, so a caller that expects another number pushes the whole table again.
function dmzLeasesPatch(puts, dels)
  if not dmz.live then return "error: no table was pushed yet" end
  local st = dmz.st
  st.lptr = st.lptr or {}
  for _, key in ipairs(dels) do
    dmz.live[key] = nil
    dmzDelLease(st, key:lower())
  end
  for key, e in pairs(puts) do
    dmz.live[key] = e
    dmzDelLease(st, key:lower())
    dmzAddLease(st, key, e)
  end
  return string.format("patched: %%d entries live, %%d lease names", dmzCount(dmz.live), dmzCount(st.lnames))
end

`
