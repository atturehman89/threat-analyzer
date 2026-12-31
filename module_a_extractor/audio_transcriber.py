"""
audio_transcriber.py - Safe voice note & audio transcription (Role 3).

Supports:
  - faster-whisper (if installed)
  - Pure-Python WAV inspection via `wave` + `struct` to detect silent,
    too-short, or empty audio clips without crashing.
"""

import io
import math
import os
import struct
import wave
from typing import Any, Dict, Union


def _read_bytes(file_path_or_bytes: Union[str, bytes, bytearray]) -> bytes:
    if isinstance(file_path_or_bytes, (bytes, bytearray)):
        return bytes(file_path_or_bytes)
    if isinstance(file_path_or_bytes, str) and os.path.exists(file_path_or_bytes):
        with open(file_path_or_bytes, "rb") as fh:
            return fh.read()
    return b""


def _inspect_wav(data: bytes) -> Dict[str, Any]:
    """Read WAV duration and RMS energy to detect silent or very short clips."""
    try:
        with wave.open(io.BytesIO(data), "rb") as wf:
            n_channels = wf.getnchannels()
            sampwidth = wf.getsampwidth()
            framerate = wf.getframerate()
            n_frames = wf.getnframes()
            duration = round(n_frames / float(framerate), 2) if framerate else 0.0
            raw = wf.readframes(min(n_frames, framerate * 10))  # inspect up to 10s

        is_silent = False
        if sampwidth == 2 and len(raw) >= 2:
            count = len(raw) // 2
            samples = struct.unpack(f"<{count}h", raw[: count * 2])
            rms = math.sqrt(sum(s * s for s in samples) / max(1, count))
            is_silent = rms < 25.0
        elif n_frames == 0:
            is_silent = True

        return {
            "is_wav": True,
            "duration_seconds": duration,
            "channels": n_channels,
            "sample_rate": framerate,
            "is_silent": is_silent,
        }
    except Exception:
        return {
            "is_wav": False,
            "duration_seconds": None,
            "is_silent": False,
        }


def transcribe_audio(file_path_or_bytes: Union[str, bytes, bytearray]) -> Dict[str, Any]:
    """
    Convert a voice note or audio recording into a text transcript.

    Returns:
      {
        "transcript_text": str,
        "duration_seconds": float | None,
        "status": "ok" | "silent" | "too_short" | "empty" | "engine_unavailable",
        "is_silent_or_unclear": bool,
        "notes": list[str]
      }
    """
    notes = []
    data = _read_bytes(file_path_or_bytes)

    if not data:
        return {
            "transcript_text": "",
            "duration_seconds": 0.0,
            "status": "empty",
            "is_silent_or_unclear": True,
            "notes": ["Audio file is empty or could not be read."],
        }

    wav_info = _inspect_wav(data)
    duration = wav_info["duration_seconds"]

    if wav_info["is_wav"]:
        if duration is not None and duration < 0.3:
            notes.append(f"Audio clip is too short ({duration}s) to transcribe reliably.")
            return {
                "transcript_text": "",
                "duration_seconds": duration,
                "status": "too_short",
                "is_silent_or_unclear": True,
                "notes": notes,
            }
        if wav_info["is_silent"]:
            notes.append("Audio clip appears silent or contains no clear speech.")
            return {
                "transcript_text": "",
                "duration_seconds": duration,
                "status": "silent",
                "is_silent_or_unclear": True,
                "notes": notes,
            }

    # Try faster-whisper if installed and a file path was provided
    if isinstance(file_path_or_bytes, str) and os.path.exists(file_path_or_bytes):
        try:
            from faster_whisper import WhisperModel  # type: ignore

            model = WhisperModel("tiny", device="cpu", compute_type="int8")
            segments, _info = model.transcribe(file_path_or_bytes)
            transcript = " ".join(seg.text.strip() for seg in segments if seg.text).strip()
            if not transcript:
                notes.append("No clear speech detected in audio.")
            return {
                "transcript_text": transcript,
                "duration_seconds": duration,
                "status": "ok" if transcript else "silent",
                "is_silent_or_unclear": not bool(transcript),
                "notes": notes,
            }
        except Exception:
            pass

    notes.append(
        "Voice note received safely, but no local speech-to-text engine "
        "(faster-whisper) is installed on this machine."
    )
    return {
        "transcript_text": "",
        "duration_seconds": duration,
        "status": "engine_unavailable",
        "is_silent_or_unclear": False,
        "notes": notes,
    }
