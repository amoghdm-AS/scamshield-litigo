"""Unit tests for scamshield.voice (all network calls mocked)."""

import io
import sys
import wave
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import speech_recognition as sr
import voice


def _make_silent_wav_bytes() -> bytes:
    """Generate minimal valid 16-bit mono WAV bytes in memory (no ffmpeg)."""
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(16000)
        wf.writeframes(b"\x00\x00" * 1600)
    return buf.getvalue()


def test_transcribe_audio_english_and_kannada():
    wav_bytes = _make_silent_wav_bytes()
    with patch.object(
        sr.Recognizer, "recognize_google", return_value="Share your OTP"
    ) as mock_rec:
        out_en = voice.transcribe_audio(wav_bytes, lang="en")
        assert out_en == "Share your OTP"
        assert mock_rec.call_args.kwargs["language"] == "en-IN"

        out_kn = voice.transcribe_audio(wav_bytes, lang="kn")
        assert out_kn == "Share your OTP"
        assert mock_rec.call_args.kwargs["language"] == "kn-IN"


def test_transcribe_audio_handles_errors_gracefully():
    wav_bytes = _make_silent_wav_bytes()
    with patch.object(
        sr.Recognizer, "recognize_google", side_effect=sr.RequestError("offline")
    ):
        assert voice.transcribe_audio(wav_bytes, lang="en") is None

    with patch.object(
        sr.Recognizer, "recognize_google", side_effect=sr.UnknownValueError()
    ):
        assert voice.transcribe_audio(wav_bytes, lang="kn") is None

    assert voice.transcribe_audio(b"", lang="en") is None


def test_speak_caches_and_handles_failures():
    voice._cached_tts_bytes.cache_clear()

    fake_tts_instance = MagicMock()
    fake_tts_instance.write_to_fp.side_effect = lambda fp: fp.write(b"FAKE_MP3")

    with patch("voice.gTTS", return_value=fake_tts_instance) as mock_gtts:
        audio1 = voice.speak("Hello", lang="en")
        audio2 = voice.speak("Hello", lang="en")
        assert audio1 == b"FAKE_MP3"
        assert audio2 == b"FAKE_MP3"
        # Cached on second call
        assert mock_gtts.call_count == 1
        assert mock_gtts.call_args.kwargs["lang"] == "en"

    # Network failure should return None and not crash
    voice._cached_tts_bytes.cache_clear()
    with patch("voice.gTTS", side_effect=ConnectionError("no internet")):
        assert voice.speak("ನಮಸ್ಕಾರ", lang="kn") is None
