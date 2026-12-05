"""
This module provides socket utilities for the pyiotdevice library.

It includes functions to send raw requests over a TCP connection,
parse the responses, and handle errors such as invalid data or timeouts.
"""

import asyncio
import contextlib
import logging
import socket

from .custom_exceptions import InvalidDataException

_LOGGER = logging.getLogger(__name__)

# Define default port for ac communication
DEFAULT_PORT = 15914

# The Wi-Fi module only has a handful of sockets. Talk to each device one
# connection at a time and give it a moment to release the socket afterwards.
SOCKET_RELEASE_DELAY = 0.2
_HOST_LOCKS: dict = {}


def _get_host_lock(ip_address: str) -> asyncio.Lock:
    """Return the lock that serializes connections to one device."""
    lock = _HOST_LOCKS.get(ip_address)
    if lock is None:
        lock = _HOST_LOCKS[ip_address] = asyncio.Lock()
    return lock


def _response_complete(data: bytes) -> bool:
    """Return True once headers and a body of Content-Length bytes arrived."""
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        return False
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            try:
                return len(body) >= int(value.strip())
            except ValueError:
                return False
    return False


async def _async_read_response(reader, timeout: float) -> bytes:
    """Read until the response is complete, EOF, or the timeout expires.

    A single read(1024) can return a partial response, which then fails to
    parse. If the timeout expires after some data arrived, return what we have
    and let the caller validate it.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    data = b""
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            if data:
                return data
            raise asyncio.TimeoutError()
        try:
            chunk = await asyncio.wait_for(reader.read(4096), remaining)
        except asyncio.TimeoutError:
            if data:
                return data
            raise
        if not chunk:
            return data
        data += chunk
        if _response_complete(data):
            return data


def check_not_found_case(response: str) -> bool:
    """
    Check if the response indicates a 'not found' case.

    Args:
        response (str): The HTTP response string.

    Returns:
        bool: True if the response does not contain "404 Not Found", False otherwise.
    """
    return "404 Not Found" not in response


def send_http_request(
    ip_address: str, port: int = DEFAULT_PORT, request_str: str = "", timeout: int = 20
):
    """
    Send an HTTP request over a TCP connection and return the parsed response.

    Args:
        ip_address (str): The IP address of the server.
        port (int): The port to connect to.
        request_str (str): The HTTP request string.
        timeout (int): The connection timeout in seconds (default is 20).

    Returns:
        tuple: A tuple containing the headers (str) and body (str) of the HTTP response.

    Raises:
        InvalidDataException: For 404 status code or has an invalid format.
        Exception: For other unexpected errors during the connection.
    """
    try:
        # Open a TCP connection
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            _LOGGER.debug("Connecting to %s:%s...", ip_address, port)
            client.connect((ip_address, port))

            # Send the HTTP request
            logging.debug("Sending request...")
            client.sendall(request_str.encode("utf-8"))

            # Receive the response
            _LOGGER.debug("Receiving response...")
            response_data = client.recv(1024).decode("utf-8")

        # Check if the response indicates a "not found" case
        if not check_not_found_case(response_data):
            _LOGGER.debug("Received 404 Not Found in response.")
            raise InvalidDataException()

        # Parse the response
        response_parts = response_data.split("\r\n\r\n")
        if len(response_parts) < 2:
            _LOGGER.debug("Invalid HTTP response format.")
            raise InvalidDataException()

        headers, body = response_parts[0], response_parts[1]

        return headers, body

    except socket.timeout:
        _LOGGER.debug("Connection to %s:%s timed out.", ip_address, port)
        raise
    except Exception as e:
        _LOGGER.debug("Error sending request to %s:%s: %s", ip_address, port, e)
        raise


async def async_send_http_request(
    ip_address: str, port: int = DEFAULT_PORT, request_str: str = "", timeout: int = 20
):
    """
    Asynchronously send an HTTP request over a TCP connection.

    Args:
        ip_address (str): The IP address of the server.
        port (int): The port to connect to.
        request_str (str): The HTTP request string.
        timeout (int): The connection timeout in seconds (default is 20).

    Returns:
        tuple: A tuple containing the headers (str) and body (str) of the HTTP response.

    Raises:
        InvalidDataException: For 404 status code and Invalid format.
        Exception: For other unexpected errors.
    """
    try:
        async with _get_host_lock(ip_address):
            _LOGGER.debug("Connecting to %s:%s...", ip_address, port)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip_address, port), timeout
            )
            try:
                _LOGGER.debug("Sending request...")
                writer.write(request_str.encode("utf-8"))
                await writer.drain()

                _LOGGER.debug("Receiving response...")
                response_data = await _async_read_response(reader, timeout)
            finally:
                # Always close the socket, also on timeout or error. Leaking it
                # exhausts the module's sockets until the device stops answering.
                writer.close()
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(writer.wait_closed(), 2)
            await asyncio.sleep(SOCKET_RELEASE_DELAY)

        response_text = response_data.decode("utf-8")

        # Check if the response indicates a "not found" case
        if not check_not_found_case(response_text):
            _LOGGER.debug("Received 404 Not Found in response.")
            raise InvalidDataException()

        # Parse the response by splitting headers and body
        response_parts = response_text.split("\r\n\r\n")
        if len(response_parts) < 2:
            _LOGGER.debug("Invalid HTTP response format.")
            raise InvalidDataException()

        headers, body = response_parts[0], response_parts[1]
        return headers, body

    except asyncio.TimeoutError:
        _LOGGER.debug("Connection to %s:%s timed out.", ip_address, port)
        raise
    except Exception as e:
        _LOGGER.debug("Error sending request to %s:%s: %s", ip_address, port, e)
        raise
