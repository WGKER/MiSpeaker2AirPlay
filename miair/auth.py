"""小米账号认证管理"""
import logging
import os
import re

import aiohttp
from miservice import MiAccount, MiIOService, MiNAService

from miair.config import Config

log = logging.getLogger("miair")


class AuthManager:
    """管理小米账号认证和设备服务，使用 miservice 原生登录 + 自动刷新"""

    def __init__(self, config: Config):
        self.config = config
        self.session: aiohttp.ClientSession | None = None
        self.account: MiAccount | None = None
        self.mina_service: MiNAService | None = None
        self.miio_service: MiIOService | None = None
        self._logged_in = False

    async def login(self):
        """登录小米账号，交给 MiAccount 自行维护 token 与刷新"""
        os.makedirs(self.config.conf_path, exist_ok=True)

        if self.session is None or self.session.closed:
            self.session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=15, connect=5, sock_read=10)
            )

        token_store = self.config.mi_token_home

        # 不再手动解析 cookie、手动注入 token
        self.account = MiAccount(
            self.session,
            self.config.account,
            self.config.password,
            token_store=token_store,
        )

        try:
            # miservice 会自动：加载已有 refresh_token / 扫码 / 账号密码登录
            await self.account.login("micoapi")
            self.mina_service = MiNAService(self.account)
            self.miio_service = MiIOService(self.account)
            self._logged_in = True
            log.info("小米账号登录成功（miservice 托管凭证）")
        except Exception as e:
            self._logged_in = False
            self.mina_service = None
            self.miio_service = None
            err_msg = str(e)
            err_code = self._extract_error_code(err_msg)
            if err_code == "87001" or "captcha" in err_msg.lower():
                log.error("登录需要验证码，请扫码或浏览器完成验证后重试")
            elif err_code == "70016":
                log.error("账号验证失败，检查密码、二次验证、人机验证")
            else:
                log.error(f"登录失败: {e}")

            if self.config.auto_restart:
                log.warning("登录失败，计划重启恢复")
                from miair.web.api import _restart_process
                import asyncio
                try:
                    loop = asyncio.get_running_loop()
                    loop.call_later(5, _restart_process)
                except RuntimeError:
                    _restart_process()

    async def ensure_login(self):
        """保证可用，miservice 内部会自动尝试刷新 token"""
        if self.mina_service is None or not self._logged_in:
            await self.login()

    @staticmethod
    def _extract_error_code(err_msg: str) -> str:
        m = re.search(r"\b(\d{4,6})\b", err_msg)
        return m.group(1) if m else ""

    async def get_device_list(self) -> list[dict]:
        await self.ensure_login()
        if not self._logged_in:
            log.warning("未登录，无法获取设备列表")
            return []
        try:
            devices = await self.mina_service.device_list()
            return devices or []
        except Exception as e:
            log.warning(f"设备列表请求异常：{e}")
            await self.close()
            await self.login()
            if not self._logged_in:
                return []
            try:
                devices = await self.mina_service.device_list()
                return devices or []
            except Exception as e2:
                log.error(f"重试后仍然获取设备列表失败：{e2}")
                return []

    async def update_speakers_info(self):
        devices = await self.get_device_list()
        did_list = self.config.get_did_list()
        for device in devices:
            miot_did = device.get("miotDID", "")
            if miot_did in did_list:
                speaker = self.config.get_speaker(miot_did)
                speaker.device_id = device.get("deviceID", "")
                speaker.hardware = device.get("hardware", "")
                if not speaker.name:
                    speaker.name = device.get("name", "")
                speaker.ensure_udn()
                log.info(
                    f"已更新设备信息: {speaker.name} "
                    f"(did={miot_did}, device_id={speaker.device_id}, "
                    f"hardware={speaker.hardware})"
                )

    def is_logged_in(self) -> bool:
        return self._logged_in and self.account is not None

    async def close(self):
        if self.session and not self.session.closed:
            await self.session.close()
        self.session = None
        self.account = None
        self.mina_service = None
        self.miio_service = None
        self._logged_in = False
