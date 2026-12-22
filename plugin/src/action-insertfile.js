/*\
title: $:/plugins/tw-enc-sync/action-insertfile.js
type: application/javascript
module-type: widget

<$action-enc-insertfile/>: opens the browser's file dialog, imports the chosen files as tiddlers (they are then stored encrypted like
every other tiddler) and inserts a reference at the cursor of the surrounding editor:
  images (png, jpeg, gif, webp, svg)  -> [img[Title]]   (also published with a blog post)
  everything else                     -> [[Title]]
Used by the editor toolbar button $:/plugins/tw-enc-sync/ui/EditorToolbar/attach. The action widget sits inside the edit-text widget,
so tm-edit-text-operation bubbles to exactly that editor.

\*/
(function(){
/*jslint node: true, browser: true */
/*global $tw: false */
"use strict";

var Widget = require("$:/core/modules/widgets/widget.js").widget;
var MAX_BYTES = 64 * 1048576, WARN_BYTES = 16 * 1048576;
var IMAGE_TYPES = {"image/png": 1, "image/jpeg": 1, "image/gif": 1, "image/webp": 1, "image/svg+xml": 1};
var EXT_TYPES = {png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", svg: "image/svg+xml",
	pdf: "application/pdf", md: "text/x-markdown", txt: "text/plain", csv: "text/csv", json: "application/json"};

var InsertFileWidget = function(parseTreeNode,options) { this.initialise(parseTreeNode,options); };
InsertFileWidget.prototype = new Widget();
InsertFileWidget.prototype.render = function(parent,nextSibling) { this.computeAttributes(); this.execute(); };
InsertFileWidget.prototype.execute = function() {};
InsertFileWidget.prototype.refresh = function() { return false; };

/* A title that is safe inside [[...]] and [img[...]] and not taken yet. */
function freeTitle(name) {
	var base = String(name || "file").replace(/[\[\]{}|]/g,"-").replace(/^\$:\//,"").replace(/\s+/g," ").trim().substr(0,120) || "file";
	var t = base, n = 2, dot = base.lastIndexOf(".");
	while($tw.wiki.tiddlerExists(t) || $tw.wiki.isShadowTiddler(t)) {
		t = dot > 0 ? base.substr(0,dot) + " (" + n + ")" + base.substr(dot) : base + " (" + n + ")"; n++;
	}
	return t;
}
function typeOf(file) {
	var ext = (/\.([A-Za-z0-9]+)$/.exec(file.name || "") || [])[1];
	return (ext && EXT_TYPES[ext.toLowerCase()]) || file.type || "application/octet-stream";
}

InsertFileWidget.prototype.invokeAction = function(triggeringWidget,event) {
	var self = this, doc = this.document && this.document.createElement ? this.document : document;
	var input = doc.createElement("input");
	input.type = "file"; input.multiple = true; input.style.display = "none";
	doc.body.appendChild(input);
	input.addEventListener("change",function() {
		var files = Array.prototype.slice.call(input.files || []);
		input.parentNode && input.parentNode.removeChild(input);
		if(!files.length) { return; }
		var total = files.reduce(function(a,f) { return a + f.size; },0);
		if(files.some(function(f) { return f.size > MAX_BYTES; })) { alert("Files larger than " + (MAX_BYTES >> 20) + " MB cannot be attached."); return; }
		if(total > WARN_BYTES && !confirm("Attach " + Math.round(total / 1048576) + " MB? Large files make the vault slower to sync.")) { return; }
		Promise.all(files.map(function(f) {
			return new Promise(function(resolve,reject) {
				var type = typeOf(f), text = /^text\//.test(type) || type === "application/json", r = new FileReader();
				r.onerror = function() { reject(r.error); };
				r.onload = function() {
					var data = text ? String(r.result) : String(r.result).replace(/^data:[^,]*,/,"");
					resolve({title: freeTitle(f.name), type: type, text: data});
				};
				if(text) { r.readAsText(f); } else { r.readAsDataURL(f); }
			});
		})).then(function(items) {
			var refs = items.map(function(it) { return IMAGE_TYPES[it.type] ? "[img[" + it.title + "]]" : "[[" + it.title + "]]"; });
			// insert first (the editor is still the one the click came from), then create the tiddlers
			self.dispatchEvent({type: "tm-edit-text-operation", param: "replace-selection", paramObject: {text: refs.join("\n\n") + "\n"}});
			items.forEach(function(it) {
				$tw.wiki.addTiddler(new $tw.Tiddler($tw.wiki.getCreationFields(),{title: it.title, type: it.type, text: it.text},$tw.wiki.getModificationFields()));
			});
		},function(e) { alert("Could not read the file: " + (e && e.message || e)); });
	},{once: true});
	input.click();
	return true;
};

exports["action-enc-insertfile"] = InsertFileWidget;
})();
