"""`pqchannel tls-check` logic, with a fake openssl binary (CI runners do not all have OpenSSL 3.5)."""
import stat

from pqchannel.tlscheck import check


def fake_openssl(tmp_path, version: str, handshake_ok: bool):
    p = tmp_path / "openssl"
    p.write_text(
        "#!/bin/sh\n"
        f'if [ "$1" = version ]; then echo "OpenSSL {version} 1 Jan 2026"; exit 0; fi\n'
        'echo "$@" > "$(dirname "$0")/args"\n'
        + ('echo "CONNECTION ESTABLISHED"; echo "Protocol version: TLSv1.3"; exit 0\n' if handshake_ok
           else 'echo "handshake failure" >&2; exit 1\n'))
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


def test_pq_server_passes_and_only_hybrid_group_is_offered(tmp_path, capsys):
    assert check("example.com:443", fake_openssl(tmp_path, "3.5.1", True))
    args = (tmp_path / "args").read_text()
    assert "-groups X25519MLKEM768" in args and "-tls1_3" in args
    assert "OK" in capsys.readouterr().out


def test_classical_server_fails(tmp_path, capsys):
    assert not check("example.com", fake_openssl(tmp_path, "3.5.1", False))
    assert "NOT PQ" in capsys.readouterr().out


def test_old_openssl_refused(tmp_path, capsys):
    assert not check("example.com", fake_openssl(tmp_path, "3.0.13", True))
    assert "too old" in capsys.readouterr().out
