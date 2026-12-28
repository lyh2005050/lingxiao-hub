const { app, BrowserWindow, shell } = require("electron");

// 远程站点地址：壳只内嵌 WebView，不打包后端与 Python 服务。
const SITE_URL = "https://629.xiaoye.asia/";
const ALLOWED_HOST = "xiaoye.asia";

function safeHost(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

function isAllowed(url) {
  const host = safeHost(url);
  return host != null && host.endsWith(ALLOWED_HOST);
}

function createWindow() {
  const win = new BrowserWindow({
    width: 1280,
    height: 800,
    minWidth: 1024,
    minHeight: 640,
    title: "凌霄中枢",
    icon: "resources/icon.png",
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  win.setMenuBarVisibility(false);
  win.loadURL(SITE_URL);

  // 站内链接留在窗口；站外链接交给系统默认浏览器打开。
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (isAllowed(url)) return { action: "allow" };
    shell.openExternal(url);
    return { action: "deny" };
  });

  win.webContents.on("will-navigate", (event, url) => {
    if (!isAllowed(url)) {
      event.preventDefault();
      shell.openExternal(url);
    }
  });
}

app.whenReady().then(() => {
  createWindow();
  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});
