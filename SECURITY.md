# Security Policy

## Purpose

Tnsyr is a research tool for studying PE binary execution, Win32 API behavior, and format interpretation boundaries. It is intended for security research, education, and analysis of how Windows executables interact with their environment.

## Reporting Vulnerabilities

If you discover a security vulnerability in Tnsyr itself, please report it to: security@bombadil.systems

## Intended Use

This tool runs PE binaries in an isolated JavaScript environment with no access to the host system. The emulated Win32 API surface is a research approximation, not a production execution environment.

## Responsible Disclosure

If you use Tnsyr to discover vulnerabilities in other software, please follow responsible disclosure practices and report findings to the affected vendors before public disclosure.
