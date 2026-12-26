// SPDX-License-Identifier: GPL-3.0-or-later
// Every page works without this file: it only adds copy buttons and a hint
// that the page exists in the reader's language.
(function () {
  "use strict";
  var live = document.getElementById("live");

  function store(key, value) {
    try {
      if (value === undefined) return localStorage.getItem(key);
      localStorage.setItem(key, value);
    } catch (e) {}
    return null;
  }

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) {}
    area.remove();
    return ok ? Promise.resolve() : Promise.reject();
  }

  function copy(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () { return fallbackCopy(text); });
    }
    return fallbackCopy(text);
  }

  function bind(button, text) {
    var label = button.textContent;
    button.addEventListener("click", function () {
      function show(message) {
        button.textContent = message;
        live.textContent = message;
        setTimeout(function () { button.textContent = label; live.textContent = ""; }, 1800);
      }
      copy(text).then(
        function () { show(live.dataset.copied); },
        function () { show(live.dataset.failed); }
      );
    });
  }

  document.querySelectorAll("button[data-copy]").forEach(function (button) {
    button.hidden = false;
    bind(button, button.dataset.copy);
  });

  document.querySelectorAll("article pre").forEach(function (pre) {
    var box = document.createElement("div");
    var button = document.createElement("button");
    box.className = "code";
    button.type = "button";
    button.textContent = live.dataset.copy;
    pre.parentNode.insertBefore(box, pre);
    box.appendChild(pre);
    box.appendChild(button);
    bind(button, pre.textContent.trim());
  });

  // sileo:// opens only where Sileo is installed: inside iDroid (or a jailbroken
  // device). Elsewhere copying the address is the useful action.
  if (!/iPhone|iPad|iPod/.test(navigator.userAgent)) {
    document.documentElement.classList.add("outside");
  }

  // Suggest the other language; never redirect, so shared links open as sent.
  document.querySelectorAll("a.lang").forEach(function (link) {
    link.addEventListener("click", function () { store("lang", link.lang); });
  });
  var other = document.querySelector("a.lang");
  var bar = document.querySelector(".suggest");
  var wanted = (navigator.language || "").slice(0, 2).toLowerCase();
  var here = document.documentElement.lang.slice(0, 2);
  if (other && bar && !store("lang") && wanted !== here && wanted === other.lang.slice(0, 2)) {
    var text = document.createElement("span");
    var go = document.createElement("a");
    var close = document.createElement("button");
    text.textContent = bar.dataset.text;
    go.textContent = bar.dataset.link;
    go.href = other.href;
    close.type = "button";
    close.textContent = "×";
    close.setAttribute("aria-label", bar.dataset.close);
    go.addEventListener("click", function () { store("lang", other.lang); });
    close.addEventListener("click", function () {
      store("lang", document.documentElement.lang);
      bar.hidden = true;
    });
    bar.lang = other.lang;
    bar.append(text, go, close);
    bar.hidden = false;
  }
})();
