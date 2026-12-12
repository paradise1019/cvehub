"""網頁的各組路由（Flask Blueprint）；web.create_app 註冊。endpoint 名稱是「組名.函式名」，例 pages.index"""
from . import api, auth, data, pages

BLUEPRINTS = (auth.bp, pages.bp, data.bp, api.bp)


def register(app):
    for bp in BLUEPRINTS:
        app.register_blueprint(bp)
