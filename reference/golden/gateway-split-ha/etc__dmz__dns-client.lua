-- dmzd: lets `dnsdist -c` reach the console (the key is in /etc/dmz/dns-console.key, root only).
local kf = io.open("/etc/dmz/dns-console.key")
if kf then setKey(kf:read("*l")); kf:close() end
controlSocket("127.0.0.1:5199")
