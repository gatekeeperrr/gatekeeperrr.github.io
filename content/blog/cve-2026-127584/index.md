---
title: "CVE-2026-127584: Heap Out-of-Bounds Write in VirtualBox's VHDX parsing"
date: 2026-12-26
description: "my first cve in oracle virtualbox's VHDX parsing"
---

## The Bug


The Bug I found is a heap out-of-bounds-read-write in Oracle VirtualBox. It is located in the code that reads the VHDX virtual disk images (src/VBox/Storage/VHDX.cpp). The bug is triggered by just opening or attaching a malicious `.vhdx` file. I just triggered a DoS, however it is likely for a bug class like this, that it can lead to RCE. 
## The BAT table

A `.vhdx` file is essentially a virtual hard drive. To the guest operating system, it appears as a regular disk with, for example, 500 GB of storage capacity. However, allocating the entire 500 GB immediately would be inefficient, especially when most of the disk is still empty. Instead, the virtual disk starts with a small file size and dynamically expands as data is written to it.
This introduces a problem. The guest OS assumes that the disk consists of equally sized, sequential blocks, but the actual data is not necessarily stored in that order. Blocks can be scattered across the virtual disk file. To keep track of them, VirtualBox uses a **BAT (Block Allocation Table)**. In simple terms, the BAT contains entries that describe where each block is physically located within the file and whether it has been allocated or is still free.


## How the bug works

The BAT tables size gets calculated by attacker controlled meta data, inside the image. 

So there are 7 important variables for the bug:

`cbSize               = Bytes of the disk ` 
`cbBlock              = Bytes of one block`
`cDataBlocks          = number of blocks`
`cBatEntries          = number of BAT entries`
`cbBatEntries         = Bytes in the table`
`sizeof(VhdxBatEntry) = fixed size of an entry `
`cbRegion             = size reserved for the BAT table`

Here is what it looks like in the official code `(VHDX.cpp:1168-1175)`: 

```cpp
// This is what the attacker can write into the Image MetaData 
pImage->cbSize   = ...   // Disksize
pImage->cbBlock  = ...   // Blocksize    

// The calculation
cDataBlocks  = pImage->cbSize / pImage->cbBlock;   // number of blocks 
cBatEntries  = cDataBlocks + (cDataBlocks-1)/uChunkRatio;  // number of BAT entries
cbBatEntries = cBatEntries * sizeof(VhdxBatEntry);  // Bytes in the BAT table

```

Important note is that `cbBatEntries` is a `uint32` so maxed size is: **4,294,967,295** or **2^32 - 1** 

This is an example, how a normal disk could look like:

```cpp
cbSize  = 512 GB = 2^39
cbBlock = 1 MB   = 2^20

cDataBlocks  = 2^39 / 2^20 = 2^19  = 524.288 Blöcke
cBatEntries  ≈ 2^19
cbBatEntries = 2^19 * 8    = 2^22  = 4 MB     
```

As you can see the `2^22` bytes BatEntries fit easy into an 32 bit unsigned int, but what if we change `cbSize`? If we change `cbSize`, `cDataBlocks` gets larger too and `cDataBlocks` multiplied by 8 is the number of bytes in the uint32 `cbBatEntries` variable. That means if we write a large enough number into the `cbSize` (attacker controlled), we can overflow the 32 bit unsigned int `cbBatEntries` variable. (Integer Overflow). 


So here is an example how a corrupted disk could look like:

```cpp
cbSize  = 2^49       
cbBlock = 2^20     

cDataBlocks  = 2^49 / 2^20 = 2^29  = 536.870.912 Blöcke   
cBatEntries  ≈ 2^29
cbBatEntries = 2^29 * 8;                                  
//           = 2^32
//           = 0        Overflow
```

 
**Step 2:**

So after this integer overflow there is a check , which looks like this:

```cpp
if (cbBatEntries <= cbRegion)   // VHDX.cpp:1177
```

This check should prevent that the size of entry bytes isn't larger than the whole region. But this check fails, because the integer overflow happens before this check, so `0 <= cbRegion` is always true. The check is useless.


**Step 3:**

Right now we only have an integer overflow, but the `cbBatEntries` gets now allocated: 

```cpp
// VHDX.cpp:1183
paBatEntries = RTMemAlloc(cbBatEntries);     // RTMemAlloc(0)
```

`cbBatEntries` is 0 so we are allocating only 1Byte heap memory for all the `cBatEntries.`

**Step 4:**

Now all entries must be reversed from file byte order to host byte order (“byte swap”). The loop uses the large number:

```cpp
// VHDX.cpp:819
for (uint32_t i = 0; i < cBatEntries; i++)          
    paBatEntriesConv[i].u64BatEntry = SET_ENDIAN_U64(paBatEntries[i].u64BatEntry);

```

The buffer is 1 Byte big, but the loop however accesses the entries from 1 to `~2^29`, just after the first entry the buffer overflows. And because of the byte swap we get the a Heap-Out-Of-Bounds Read and write!


## Impact

As I said earlier the bug is triggered by only attaching or opening a malicous file. 
The integer overflow allocates a tiny buffer while the byte swap loop runs over the full `cBatEntries` count. This yields a linear heap out of bounds write of roughly `2^29` entries, plus an out of bounds read of adjacent heap memory in the same loop.

Confirmed impact is a Denial of Service (host process crash). Given the bug class, a controlled write into neighboring heap objects combined with the read based info leak makes RCE on the host a realistic escalation path, though it would require heap grooming and is not yet demonstrated.

Oracle has assigned the following CVSS score: 5.5 `AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H`

PoC is on my github: 

https://www.oracle.com/security-alerts/cspudec2026.html
