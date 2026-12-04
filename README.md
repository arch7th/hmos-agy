# hmos-agy

鸿蒙系统运行antigravity cli

- uname返回Linux 6.6
- 关闭exebox
- 关闭自动更新偷偷下载
- 不释放ripgrep二进制

这个是可以更新的，因为agy会寻找同目录下的antigravity程序

你想更新的时候，解压缩一下就行了

code is entirely done by Gemini 4 Neon so wtfpl

## 使用 Web UI

ln -s $HOME/.gemini/antigravity-cli/antigravity-oauth-token $HOME/jetski-standalone-oauth-token

```
AGY_ENABLE_HUB=1 agy --hub
```

