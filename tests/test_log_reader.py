
import pytest

from src.log_reader import read_log_file


def test_read_log_file(tmp_path):
    log_file = tmp_path / "security.log"

    log_file.write_text(
        "Failed login from 192.168.1.10\n"
        "\n"
        "Successful login from 192.168.1.20\n",
        encoding="utf-8"
    )

    result = read_log_file(log_file)

    assert len(result) == 2
    assert "Failed login from 192.168.1.10" in result


def test_missing_file():
    with pytest.raises(FileNotFoundError):
        read_log_file("missing.log")


def test_invalid_extension(tmp_path):
    file = tmp_path / "security.txt"
    file.write_text("Test log", encoding="utf-8")

    with pytest.raises(ValueError):
        read_log_file(file)


def test_empty_file(tmp_path):
    file = tmp_path / "empty.log"
    file.write_text("", encoding="utf-8")

    assert read_log_file(file) == []
