.. Licensed to the Apache Software Foundation (ASF) under one or more
   contributor license agreements.  See the NOTICE file distributed
   with this work for additional information regarding copyright
   ownership.  The ASF licenses this file to you under the Apache
   License, Version 2.0 (the "License"); you may not use this file
   except in compliance with the License.  You may obtain a copy of
   the License at

   http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
   implied.  See the License for the specific language governing
   permissions and limitations under the License.

.. include:: ../../../common.defs

.. default-domain:: cpp

TSClientHello
*************

Synopsis
========

.. code-block:: cpp

    #include <ts/apidefs.h>

.. type:: TSClientHello

.. type:: TSClientHello::TSExtensionTypeList

   A type alias for an iterable container of extension type IDs.

.. type:: TSClientHello::TSRawExtensionTypeList

   An iterable container of every extension type ID in the ClientHello, in wire order.


Description
===========

:type:`TSClientHello` is an opaque handle to a TLS ClientHello message sent by
a client during the TLS handshake. It provides access to the client's TLS
version, cipher suites, and extensions.

The implementation abstracts differences between OpenSSL and BoringSSL to
provide a consistent interface.

Accessor Methods
================

The following methods are available to access ClientHello data:

.. function:: bool is_available() const

   Returns whether the object contains valid values. As long as
   :func:`TSVConnClientHelloGet` is called for a TLS connection, the return
   value should be `true`.

.. function:: uint16_t get_version() const

   Returns the TLS version from the ClientHello message.

.. function:: const uint8_t* get_cipher_suites() const

   Returns a pointer to the cipher suites buffer. The length is available via
   :func:`get_cipher_suites_len()`.

.. function:: size_t get_cipher_suites_len() const

   Returns the length of the cipher suites buffer in bytes.

.. function:: TSClientHello::TSExtensionTypeList get_extension_types() const

   Returns an iterable container of extension type IDs present in the ClientHello.
   This method abstracts the differences between BoringSSL (which uses an extensions
   buffer) and OpenSSL (which uses an extension_ids array), providing a consistent
   interface regardless of the SSL library in use.

   On OpenSSL, this list only contains the extensions that OpenSSL recognizes.
   GREASE values and other unrecognized extension types are omitted. Use
   :func:`get_extension_types_raw()` for the complete list.

.. function:: TSClientHello::TSRawExtensionTypeList get_extension_types_raw() const

   Returns an iterable container of every extension type ID in the ClientHello,
   in the order the client sent them. Unlike :func:`get_extension_types()`, this
   includes GREASE values and extension types the SSL library does not
   recognize. On OpenSSL, the list is read from the raw ClientHello message. On
   BoringSSL, it is identical to :func:`get_extension_types()`.

.. function:: void* _get_internal() const

   Returns a pointer to internal implementation data. This is an internal accessor for advanced use
   cases. This accessor is not part of the stable public API, and plugins must not cast or rely
   on the returned pointer type.
