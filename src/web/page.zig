//! HTML generation for the authenticated browser bridge.
//!
//! The public response is owned by the configured site directory. The bridge is a
//! minimal script-only document with no styles or external dependencies, so public
//! markup, closing tags, and resources cannot change the carrier protocol.
//!
//! The relay supplies a short-lived carrier bearer and CSP nonce. The bearer is sent
//! only as the WebSocket subprotocol and never copied into the WebSocket URL.

const std = @import("std");
const path_rules = @import("path.zig");

/// Shared relay/native-bridge grouping target, including complete frame headers.
/// This is a batching policy, not the protocol's individual DATA payload limit.
pub const native_batch_bytes: usize = 256 * 1024;

const bridge_document_head =
    \\<!doctype html>
    \\<html lang="en"><head>
    \\<meta charset="utf-8">
    \\<meta name="viewport" content="width=device-width,initial-scale=1">
    \\<meta name="tproxy-token" content="
;

const bridge_path_meta =
    \\">
    \\<meta name="tproxy-ws-path" content="
;

const bridge_script_open =
    \\">
    \\<title>Connection</title>
    \\</head><body>
    \\<script nonce="
;

const bridge_script_vars =
    \\">
    \\(function(){"use strict";
    \\var WS_PATH=
;

const bridge_token_var =
    \\,TOKEN=
;

const bridge_script_body =
    \\;
    \\var QUEUE_BYTES=33554432,QUEUE_ITEMS=16384,MAX_FRAME=1048576,MAX_FRAMES=4096;
    \\var client=null,nativeBridge=null,ws=null,wsReady=false,adopted=false,dead=false;
    \\// Keep bounded pre-WELCOME payload references for retry. Browser send() only
    \\// queues bytes locally; it does not prove the relay parsed HELLO. If it did parse
    \\// HELLO, the relay consumes the token and correctly rejects the retry.
    \\var replay=[],replayBytes=0,replayItems=0,sendIndex=0,attempts=0,retryTimer=0,pumpTimer=0;
    \\// socketQueue holds remaining payload bytes per WebSocket message. Its head index
    \\// avoids front-removal copies; bufferedAmount deltas retire whole or partial heads.
    \\var socketQueue=[],socketHead=0,socketItems=0,socketBytes=0;
    \\var up=0,down=0,lastUp=0,lastDown=0;
    \\var match=/^#android=([A-Za-z0-9_-]{43})$/.exec(location.hash||""),androidNonce=match?match[1]:null;
    \\function control(value){if(client&&!dead)try{client.control(value)}catch(e){}}
    \\function status(value){control({t:"status",state:value})}
    \\function clearReplay(){replay.length=0;replayBytes=0;replayItems=0;sendIndex=0}
    \\function clearSocketQueue(){socketQueue.length=0;socketHead=0;socketItems=0;socketBytes=0}
    \\function rawBuffered(){
    \\ if(!ws||!wsReady)return 0;
    \\ var value=Number(ws.bufferedAmount);return isFinite(value)&&value>0?value:0;
    \\}
    \\function compactSocketQueue(){
    \\ if(socketHead===socketQueue.length){clearSocketQueue();return}
    \\ if(socketHead>=1024&&socketHead*2>=socketQueue.length){socketQueue=socketQueue.slice(socketHead);socketHead=0}
    \\}
    \\function reconcileSocketQueue(){
    \\ var transmitted=socketBytes-rawBuffered();
    \\ if(transmitted<=0)return;
    \\ if(transmitted>socketBytes)transmitted=socketBytes;
    \\ while(transmitted>0&&socketHead<socketQueue.length){
    \\  var remaining=socketQueue[socketHead];
    \\  if(transmitted<remaining){socketQueue[socketHead]=remaining-transmitted;socketBytes-=transmitted;transmitted=0;break}
    \\  transmitted-=remaining;socketBytes-=remaining;socketItems--;socketHead++;
    \\ }
    \\ compactSocketQueue();
    \\}
    \\function recordSocketMessage(bytes){socketQueue.push(bytes);socketItems++;socketBytes+=bytes}
    \\function finish(report){
    \\ if(dead)return;
    \\ if(report)status("failed");
    \\ dead=true;wsReady=false;
    \\ if(retryTimer)try{clearTimeout(retryTimer)}catch(e){}
    \\ if(pumpTimer)try{clearTimeout(pumpTimer)}catch(e){}
    \\ retryTimer=0;pumpTimer=0;clearReplay();clearSocketQueue();
    \\ var socket=ws;ws=null;if(socket)try{socket.close(1000)}catch(e){}
    \\ if(nativeBridge)try{nativeBridge.onmessage=null}catch(e){}
    \\ if(client)try{client.close()}catch(e){}
    \\ client=null;nativeBridge=null;
    \\}
    \\function fail(){finish(true)}
    \\function knownType(value){return value===1||value===2||value===3||value===4||value===5||value===6||value===16||value===17||value===18||value===19||value===31}
    \\function inspectFrames(value){
    \\ var view=new DataView(value),result=[],offset=0;
    \\ while(offset<value.byteLength){
    \\  if(value.byteLength-offset<8||result.length>=MAX_FRAMES)throw new Error("invalid frame batch");
    \\  var type=view.getUint8(offset),size=view.getUint32(offset+4),end=offset+8+size;
    \\  if(!knownType(type)||size>MAX_FRAME||end>value.byteLength)throw new Error("invalid frame");
    \\  result.push({type:type,id:(view.getUint8(offset+1)<<16)|(view.getUint8(offset+2)<<8)|view.getUint8(offset+3),size:size,end:end});
    \\  offset=end;
    \\ }
    \\ if(!result.length)throw new Error("empty frame batch");
    \\ return result;
    \\}
    \\function deliverNative(value,frames){
    \\ // Forward an existing small batch without copying or waiting for more bytes.
    \\ if(value.byteLength<=NATIVE_BATCH_BYTES||frames.length===1){client.binary(value);return}
    \\ // Group larger batches up to the relay's shared target at frame boundaries. A single
    \\ // frame may still carry 1 MiB; even its base64 form fits Desktop's 2 MiB cap.
    \\ var start=0,end=0;
    \\ for(var i=0;i<frames.length;i++){
    \\  var next=frames[i].end;
    \\  if(end>start&&next-start>NATIVE_BATCH_BYTES){client.binary(value.slice(start,end));start=end}
    \\  end=next;
    \\ }
    \\ client.binary(value.slice(start,end));
    \\}
    \\function deliver(value){
    \\ var frames;
    \\ try{frames=inspectFrames(value)}catch(e){fail();return}
    \\ reconcileSocketQueue();
    \\ if(!adopted){
    \\  if(frames.length!==1||frames[0].type!==17||frames[0].id!==0||frames[0].size!==0){fail();return}
    \\  adopted=true;
    \\  if(pumpTimer){clearTimeout(pumpTimer);pumpTimer=0}
    \\  // Drop only the prefix sent on this socket. Move the unsent suffix
    \\  // into the adopted queue in order before delivering WELCOME.
    \\  for(var i=sendIndex;i<replay.length;i++){
    \\   var pending=replay[i];replay[i]=null;send(pending);if(dead)return;
    \\  }
    \\  clearReplay();
    \\ }
    \\ down+=value.byteLength;
    \\ try{
    \\  if(client.native)deliverNative(value,frames);
    \\  else client.binary(value);
    \\ }catch(e){fail()}
    \\}
    \\function schedulePump(){
    \\ if(!pumpTimer)pumpTimer=setTimeout(function(){pumpTimer=0;pump()},10);
    \\}
    \\function pump(){
    \\ if(dead||adopted||!wsReady)return;
    \\ while(sendIndex<replay.length){
    \\  reconcileSocketQueue();
    \\  var value=replay[sendIndex],room=QUEUE_BYTES-replayBytes;
    \\  // A timer can release socket bytes, never the retained replay queue.
    \\  if(replayItems>=QUEUE_ITEMS||value.byteLength>room){fail();return}
    \\  if(replayItems+socketItems>=QUEUE_ITEMS||value.byteLength>room-rawBuffered()){schedulePump();return}
    \\  try{ws.send(value)}catch(e){fail();return}
    \\  recordSocketMessage(value.byteLength);up+=value.byteLength;sendIndex++;
    \\ }
    \\}
    \\function send(value){
    \\ if(dead||!(value instanceof ArrayBuffer)||!value.byteLength)return;
    \\ reconcileSocketQueue();
    \\ if(adopted){
    \\  if(socketItems>=QUEUE_ITEMS||value.byteLength>QUEUE_BYTES-rawBuffered()){fail();return}
    \\  try{ws.send(value);recordSocketMessage(value.byteLength);up+=value.byteLength}catch(e){fail()}
    \\  return;
    \\ }
    \\ if(replayItems+socketItems>=QUEUE_ITEMS||value.byteLength>QUEUE_BYTES-replayBytes-rawBuffered()){fail();return}
    \\ replay.push(value);replayBytes+=value.byteLength;replayItems++;pump();
    \\}
    \\function connect(){
    \\ if(dead||ws)return;
    \\ status(attempts?"reconnecting":"connecting");
    \\ var socket;
    \\ try{socket=new WebSocket("wss://"+location.host+WS_PATH,"tproxy-v1."+TOKEN)}catch(e){fail();return}
    \\ ws=socket;socket.binaryType="arraybuffer";
    \\ socket.onopen=function(){if(ws!==socket||dead)return;wsReady=true;sendIndex=0;pump();if(!dead)status("connected")};
    \\ socket.onmessage=function(event){if(ws!==socket||dead)return;var value;try{value=event.data}catch(e){fail();return}if(!(value instanceof ArrayBuffer)||!value.byteLength){fail();return}deliver(value)};
    \\ socket.onerror=function(){};
    \\ socket.onclose=function(){
    \\  if(ws!==socket)return;ws=null;wsReady=false;clearSocketQueue();
    \\  if(dead)return;
    \\  if(adopted||attempts>=2){fail();return}
    \\  attempts++;retryTimer=setTimeout(function(){retryTimer=0;connect()},attempts*1000);
    \\ };
    \\}
    \\function clientControl(text){var value=null;try{value=JSON.parse(text)}catch(e){return}if(value&&value.t==="close")finish(false)}
    \\function useNative(bridge){
    \\ if(client||dead)return;nativeBridge=bridge;
    \\ client={native:true,binary:function(value){bridge.postMessage(value)},control:function(value){bridge.postMessage(JSON.stringify(value))},close:function(){bridge.onmessage=null}};
    \\ bridge.onmessage=function(event){try{var value=event.data;if(typeof value==="string"){clientControl(value);return}send(value)}catch(e){}};
    \\ control({t:"tproxy-android-init",v:1,nonce:androidNonce});connect();
    \\}
    \\function useParentPort(port){
    \\ if(client||dead)return;
    \\ client={native:false,binary:function(value){port.postMessage(value,[value])},control:function(value){port.postMessage(value)},close:function(){port.onmessage=null;if(port.close)port.close()}};
    \\ port.onmessage=function(event){try{var value=event.data;if(value instanceof ArrayBuffer){send(value);return}if(value&&value.t==="close")finish(false)}catch(e){}};
    \\ try{port.start()}catch(e){}connect();
    \\}
    \\addEventListener("message",function(event){
    \\ try{
    \\  if(client||dead||event.source!==parent||event.data===null||typeof event.data!=="object")return;
    \\  var keys=Object.keys(event.data).sort();
    \\  if(keys.length!==2||keys[0]!=="t"||keys[1]!=="v"||event.data.t!=="tproxy-init"||event.data.v!==1||!event.ports||event.ports.length!==1)return;
    \\  var source=new URL(event.origin);
    \\  if(source.protocol!=="http:"||source.hostname!=="127.0.0.1"||!source.port||source.origin!==event.origin)return;
    \\  useParentPort(event.ports[0]);
    \\ }catch(e){}
    \\});
    \\addEventListener("pagehide",function(){finish(false)},{once:true});
    \\setInterval(function(){if(!client||dead)return;var du=up-lastUp,dd=down-lastDown;if(!du&&!dd)return;lastUp=up;lastDown=down;control({t:"traffic",up:du,down:dd})},1000);
    \\var native=null;try{native=window.TelegramWebProxy}catch(e){}
    \\if(native&&typeof native.postMessage==="function"&&androidNonce)useNative(native);
    \\try{history.replaceState(null,"",location.pathname)}catch(e){}
    \\})();
    \\</script>
    \\</body></html>
;

/// Render a self-contained bridge document for one short-lived carrier token.
pub fn renderSessionBridge(allocator: std.mem.Allocator, ws_path: []const u8, token: []const u8, nonce: []const u8) ![]u8 {
    if (!path_rules.isCanonicalWsPath(ws_path)) return error.InvalidWsPath;
    if (token.len != 43 or !isBase64Url(token)) return error.InvalidSessionToken;
    if (nonce.len == 0 or nonce.len > 128 or !isBase64Url(nonce)) return error.InvalidScriptNonce;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, bridge_document_head);
    try out.appendSlice(allocator, token);
    try out.appendSlice(allocator, bridge_path_meta);
    try appendHtmlAttribute(allocator, &out, ws_path);
    try out.appendSlice(allocator, bridge_script_open);
    try out.appendSlice(allocator, nonce);
    try out.appendSlice(allocator, bridge_script_vars);
    try appendJsString(allocator, &out, ws_path);
    try out.appendSlice(allocator, bridge_token_var);
    try appendJsString(allocator, &out, token);
    try out.print(allocator, ";var NATIVE_BATCH_BYTES={d}", .{native_batch_bytes});
    try out.appendSlice(allocator, bridge_script_body);
    return out.toOwnedSlice(allocator);
}

fn isBase64Url(value: []const u8) bool {
    for (value) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    return true;
}

fn appendHtmlAttribute(allocator: std.mem.Allocator, out: *std.ArrayList(u8), value: []const u8) !void {
    for (value) |c| switch (c) {
        '&' => try out.appendSlice(allocator, "&amp;"),
        '"' => try out.appendSlice(allocator, "&quot;"),
        '<' => try out.appendSlice(allocator, "&lt;"),
        '>' => try out.appendSlice(allocator, "&gt;"),
        else => try out.append(allocator, c),
    };
}

fn appendJsString(allocator: std.mem.Allocator, out: *std.ArrayList(u8), value: []const u8) !void {
    try out.append(allocator, '"');
    for (value) |c| switch (c) {
        '"', '\\' => {
            try out.append(allocator, '\\');
            try out.append(allocator, c);
        },
        '<', '>', '&' => try out.print(allocator, "\\u{x:0>4}", .{c}),
        '\r', '\n' => return error.InvalidWebSocketPath,
        else => {
            if (c < 0x20 or c == 0x7f) return error.InvalidWebSocketPath;
            try out.append(allocator, c);
        },
    };
    try out.append(allocator, '"');
}

test "session bridge is standalone and keeps bearer out of websocket URL" {
    const allocator = std.testing.allocator;
    const token = "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT";
    const html = try renderSessionBridge(allocator, "/relay/Path_1/api/v1/socket", token, "nonce_123");
    defer allocator.free(html);

    try std.testing.expect(std.mem.containsAtLeast(u8, html, 1, "<meta name=\"tproxy-token\" content=\"" ++ token ++ "\">"));
    try std.testing.expect(std.mem.containsAtLeast(u8, html, 1, "<meta name=\"tproxy-ws-path\" content=\"/relay/Path_1/api/v1/socket\">"));
    try std.testing.expect(std.mem.containsAtLeast(u8, html, 1, "<script nonce=\"nonce_123\">"));
    try std.testing.expect(std.mem.containsAtLeast(u8, html, 1, ";var NATIVE_BATCH_BYTES=262144;"));
    try std.testing.expect(std.mem.containsAtLeast(u8, html, 1, "new WebSocket(\"wss://\"+location.host+WS_PATH,\"tproxy-v1.\"+TOKEN)"));
    try std.testing.expect(!std.mem.containsAtLeast(u8, html, 1, "location.search"));
}

test "session bridge validates all values embedded in markup" {
    const allocator = std.testing.allocator;
    const token = "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT";
    for ([_][]const u8{ "", "socket", "//other.test/socket", "/socket?x=1", "/socket#fragment", "/a\\b", "/a\nb", "/a/../socket", "/a/%2E/socket", "/a<b>" }) |path| {
        try std.testing.expectError(error.InvalidWsPath, renderSessionBridge(allocator, path, token, "nonce"));
    }
    try std.testing.expectError(error.InvalidSessionToken, renderSessionBridge(allocator, "/s", "short", "nonce"));
    try std.testing.expectError(error.InvalidScriptNonce, renderSessionBridge(allocator, "/s", token, "bad nonce"));
}

test "session bridge escapes websocket path for HTML and JavaScript" {
    const allocator = std.testing.allocator;
    const html = try renderSessionBridge(
        allocator,
        "/a&b'c/%22",
        "TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT",
        "nonce",
    );
    defer allocator.free(html);
    try std.testing.expect(std.mem.containsAtLeast(u8, html, 1, "/a&amp;b'c/%22"));
    try std.testing.expect(std.mem.containsAtLeast(u8, html, 1, "/a\\u0026b'c/%22"));
}
