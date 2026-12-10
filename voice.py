"""
ScamShield Voice Support (Speech-to-Text & Text-to-Speech)
----------------------------------------------------------
Pure Python module with NO Streamlit imports so it can be unit-tested and
reused independently.

- `transcribe_audio(audio_bytes, lang)`:
    Reads WAV bytes directly from `st.audio_input` using
    `sr.AudioFile(io.BytesIO(...))` (no pydub/ffmpeg required) and calls
    Google Speech Recognition (`en-IN` or `kn-IN`).
- `speak(text, lang)`:
    Uses `gTTS` (`en` or `kn`) to generate MP3 bytes for `st.audio`, cached
    with `functools.lru_cache` so repeated instructions/verdicts don't make
    duplicate network calls.

Both functions catch all network/recognition errors and return `None`
gracefully so the rest of ScamShield continues working offline.
"""

from __future__ import annotations

from functools import lru_cache
import io

from gtts import gTTS
import speech_recognition as sr


def transcribe_audio(audio_bytes: bytes, lang: str = "en") -> str | None:
    """
    Transcribe WAV audio bytes into text using Google Speech Recognition.

    Args:
        audio_bytes: Raw WAV bytes from `st.audio_input`.
        lang: "kn" for Kannada (`kn-IN`) or "en" for Indian English (`en-IN`).

    Returns:
        Transcribed text string, or `None` if audio could not be understood
        or the speech service is unreachable.
    """
    if not audio_bytes:
        return None

    sr_lang = "kn-IN" if lang == "kn" else "en-IN"
    recognizer = sr.Recognizer()

    try:
        with sr.AudioFile(io.BytesIO(audio_bytes)) as source:
            audio_data = recognizer.record(source)
        transcript = recognizer.recognize_google(audio_data, language=sr_lang)
        cleaned = (transcript or "").strip()
        return cleaned if cleaned else None
    except (sr.UnknownValueError, sr.RequestError, ValueError, OSError, EOFError):
        return None
    except Exception:
        # Never leak raw stack traces to elderly/non-technical users
        return None


@lru_cache(maxsize=64)
def _cached_tts_bytes(text: str, tts_lang: str) -> bytes:
    """
    Generate and cache MP3 audio bytes via gTTS.
    Separated from `speak()` so transient network failures are NOT cached.
    """
    buf = io.BytesIO()
    tts = gTTS(text=text, lang=tts_lang)
    tts.write_to_fp(buf)
    return buf.getvalue()


def speak(text: str, lang: str = "en") -> bytes | None:
    """
    Convert text to MP3 audio bytes for playback in `st.audio`.

    Returns `None` if text is empty or gTTS is unreachable.
    """
    cleaned = (text or "").strip()
    if not cleaned:
        return None

    tts_lang = "kn" if lang == "kn" else "en"
    try:
        return _cached_tts_bytes(cleaned, tts_lang)
    except Exception:
        return None
