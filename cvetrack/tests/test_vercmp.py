"""版本比較：結果需與 dpkg --compare-versions 相同（和 cvehub 的 tests/test_vercmp.py 同一組案例）"""
import pytest

from cvetrack.core.vercmp import BadVersion, vercmp

CASES = [
    ("1.0", "1.0", 0), ("1.0", "1.1", -1), ("1.10", "1.9", 1),
    ("1.0~rc1", "1.0", -1), ("1.0~rc1", "1.0~rc2", -1), ("1.0", "1.0+b1", -1),
    ("1:1.0", "2.0", 1), ("0:1.0", "1.0", 0),
    ("3.0.13-0ubuntu3", "3.0.13-0ubuntu3.16", -1), ("3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.16", -1),
    ("1.1.1f-1ubuntu2.24", "1.1.1f-1ubuntu2.24+esm1", -1), ("1.1.1f-1ubuntu2.24+esm1", "1.1.1f-1ubuntu2.24+esm2", -1),
    ("7.0.0-38.38~24.04.4", "7.0.0-38.38", -1), ("6.8.0-139.139", "6.8.0-147.147", -1),
    ("2.0-1", "2.0-1ubuntu1", -1), ("1.0a", "1.0", 1), ("1.0", "1.0-0", 0),
]


def _sign(n):
    return (n > 0) - (n < 0)


@pytest.mark.parametrize("a,b,want", CASES)
def test_like_dpkg(a, b, want):
    assert _sign(vercmp(a, b)) == want
    assert _sign(vercmp(b, a)) == -want


def test_non_ascii_digit_does_not_hang():
    """「²」「①」的 str.isdigit() 是 True：之前比較這種版本會無窮迴圈，同步卡住"""
    assert vercmp("1.0²", "1.0") != 0
    assert vercmp("1.0", "1.0①") != 0
    with pytest.raises(BadVersion):
        vercmp("²:1", "1")
    with pytest.raises(ValueError):        # BadVersion 是 ValueError：呼叫端照舊用 ValueError 接
        vercmp("x:1", "1")


def test_long_numbers():
    """數字段超過 int() 的 4300 位上限也照 dpkg 比較"""
    assert vercmp("1." + "9" * 5000, "1.2") > 0
    assert vercmp("1." + "0" * 5000 + "1", "1.1") == 0
