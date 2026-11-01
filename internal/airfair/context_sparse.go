package airfair

// ios16ContextSparseResult retains the state outputs consumed by the following
// seed stage. These are semantic values from the recovered transform, not
// native stack offsets or captured device data.
type ios16ContextSparseResult struct {
	stream ios16ContextPrefixStream
	state  ios16ContextSparseState
}

type ios16ContextSparseState struct {
	firstLane0Source   uint32
	firstLane5Source   uint32
	firstLane6Source   uint32
	firstLane9Source   uint32
	firstLane12Source  uint32
	firstLane13Source  uint32
	firstLane14Source  uint32
	secondLane2Source  uint32
	secondLane7Source  uint32
	secondLane8Source  uint32
	secondLane11Source uint32
	secondLane14Source uint32
	secondLane15Source uint32
	seedW9             uint32
	seedW10            uint32
	seedW11            uint32
	seedW12            uint32
	seedW15            uint32
	seedW17            uint32
	seedW28            uint32
}

// seedInputs maps the semantic outputs of the sparse transform into the two
// normalized lane vectors consumed by deriveIOS16ContextSeed. The remaining
// scalars are build-pinned constants established by the straight-line
// transition from RVA 0xb885cc to the seed block at RVA 0xb8c6b8.
func (state ios16ContextSparseState) seedInputs() ios16ContextSeedInputs {
	return ios16ContextSeedInputs{
		firstPass: [16]uint32{
			state.firstLane0Source ^ ((0x2bc91379 + 0xe5ffa3e6) & 0xee376bfd) ^ 0x51,
			0xffffffec,
			0x94 - 0x25,
			state.seedW12 - 0x48,
			0xfd,
			state.firstLane5Source,
			state.firstLane6Source ^ 0x3c,
			0x2f,
			state.seedW28 - 0x35,
			state.firstLane9Source - 0x2f,
			state.seedW11 - 5,
			0xd4,
			state.firstLane12Source ^ 0x79,
			state.firstLane13Source ^ 0x79,
			state.firstLane14Source,
			0xb5,
		},
		secondPass: [16]uint32{
			state.seedW15 - 0x72,
			0x23,
			state.secondLane2Source ^ 0x0f,
			state.seedW10 - 0x6a,
			0xffffffc0,
			0xffffffe6,
			0xa1,
			state.secondLane7Source - 0x10,
			state.secondLane8Source - 0x3b,
			0x83,
			0x76,
			state.secondLane11Source,
			0xab - 0x38,
			state.seedW9 - 0x5e,
			state.secondLane14Source ^ 0x79,
			state.secondLane15Source - 0x4a,
		},
	}
}

func low8(value uint32) uint32 {
	return value & 0xff
}

func setLow8(target *uint32, value uint32) {
	*target = (*target & 0xffffff00) | low8(value)
}

func negatedByteShift(value uint32) uint32 {
	return uint32(-int8(byte(value))) & 7
}

// applyIOS16ContextSparse applies the straight-line protected state transform
// recovered at fairplayd.H2 RVA 0xb86520..0xb885cc. All arithmetic is uint32
// unless an explicit byte operation is shown; setLow8 models ARM partial-byte
// values preserved by Hex-Rays across reused W registers.
func applyIOS16ContextSparse(input ios16ContextPrefixStream) ios16ContextSparseResult {
	s := input
	table9 := ios16ContextLookup9
	lookup20 := func(index uint32) uint32 {
		return uint32(s[383+int(index&0x3f)])
	}
	lookup26 := func(index uint32) uint32 {
		return uint32(s[319+int(index&0x3f)])
	}
	const mask uint32 = 0x79

	v6 := uint32(s[109] ^ 0x79)
	v7 := uint32(s[21] ^ 0x79)
	v8 := v6 | v7
	v9 := uint32(0x4db6)
	var st ios16ContextSparseState
	var v12, v13, v14, v15 uint32
	var v16, v17, v18, v19, v20, v21, v22, v23, v24 uint32
	var v25, v26, v27, v28, v29, v30, v31, v32 uint32
	var v33, v34, v35, v36, v37, v38, v39, v40, v41, v42 uint32
	var v43, v44, v45, v46, v47, v48, v49, v50, v51, v52 uint32
	var v53, v54, v55, v56, v57, v58, v59, v60, v61, v62 uint32
	var v63, v64, v65, v66, v67, v68, v69, v70, v71, v72 uint32
	var v73, v74, v75, v76, v77, v78, v79, v80, v81, v82 uint32
	var v83, v84, v85, v86, v87, v88, v89, v90, v91, v92 uint32
	var v93, v94, v95, v96, v97, v98, v99, v100, v101 uint32
	var v102, v103, v104, v105, v106, v107, v108, v109 uint32
	var v110, v111, v112, v113, v114, v115, v117 uint32
	var v116 uint64
	var v118, v119 uint32
	var t uint32

	v12 = (((v8 - ((2 * v8) & 0x16) + 11) & (v9 - 8003)) ^ 3) |
		(((v7 & v6) - ((2 * (v7 & v6)) & 0xffffffc8) + 100) ^ 0x64)
	v13 = (v12 - ((2 * v12) & 0x6e) + 55) ^ 0x37
	v14 = ((2 * low8(v13) * low8(v13) * low8(v13)) & 0x78) + ((v13 * v13 * v13) ^ 0xffffffbc)
	v15 = 0
	setLow8(&v13, (^lookup26(uint32((s[40]&0x3f)^0x39)))&0x75)
	setLow8(&v13, ((((2*v13)|0x52)-v13+23)&0x75)^0xed)
	v16 = uint32(s[355])
	v17 = lookup20(uint32((s[52] & 0x3f) ^ 0x39))
	st.firstLane5Source = v9
	v18 = ((v17 ^ mask) & (v16 ^ mask)) - ((2 * ((v17 ^ mask) & (v16 ^ mask))) & 0x34) + 26
	v19 = (((2 * ((v16 & 0x7b) ^ 3)) | 0x44) - ((v16 & 0x7b) ^ 3) - 34) ^ 0xde
	v20 = (((v19 | 0xcb) - (v19 | 0x34) + 52) ^ 0x36) | (v18 ^ 0x1a)
	v21 = v20 - ((2 * v20) & 0x10) + 8
	setLow8(&v13, (v13-((2*v13)&0xc0)+98)^0x62)
	v22 = v21 ^ 8
	v23 = (((v21 | v13) - 2*((v21|v13)&1) + 33) & 0x2b) ^ 0xe0
	setLow8(&v13, ((v23-((2*v23)&0x40)-80)^0x71)|(((v22&v13)-((2*(v22&v13))&0xb0)+88)^0x58))
	setLow8(&v13, uint32(s[94]^byte(mask))+(v13^8)-((2*v13)&0xef)-8)
	s[94] = mixIOS16ContextSeedByte(v13)
	v24 = uint32(table9[(s[85]&0x3f)^0x39]) & 0x40
	s[64] ^= byte(((((uint32(s[139])&0x80)-v24-30)&0xc0)^0xaa)-2*((((66-v24)&0x40)|5)^((66-v24)|0x2f))+47) ^ 0x2f
	v25 = lookup26(uint32((s[157]&0x3f)^0x39)) ^ 0xffffff86
	v26 = (uint32(s[125]) & 0xc9) ^ 0x59
	v27 = (((((2 * v26) & 0x390) - v26 + 21) ^ 7) + (((2 * (((2 * v26) & 0x390) - v26 + 21)) & 0xffffffe0) ^ 0xfffffffb) + 119) ^ (v25 + ((2*v25 - 4) & 0xffffff80) + 62)
	v28 = lookup26(uint32((s[104]&0x3f)^0x39)) ^ mask
	v29 = (((uint32(s[387]) & 0x81) ^ 0xfffffff3) - (uint32(s[387]) & 0x20)) ^ 0xffffffd2 | ((uint32(s[387]) & 0x3e) ^ 6)
	v30 = ((v29 - ((2 * low8(v29)) & 0x60) + 48) ^ 0x30) & ((v28*v28 - ((2 * v28 * v28) & 0xfffffff3) + 121) ^ mask)
	v31 = v30 - ((2 * v30) & 0x72)
	s[327] = 0x85
	setLow8(&v30, uint32(s[52]^0x86)+uint32(s[175]^byte(mask))+1)
	s[175] = mixIOS16ContextSeedByte(v30)
	v32 = 205 * (lookup20(uint32((s[44]&0x3f)^0x39)) ^ mask)
	st.firstLane6Source = ((v32 >> 10) - ((v32 >> 9) & 0x48) + 36) ^ 0x68
	s[100] = byte(uint32(s[100]^byte(mask)) - ((2*uint32(s[100]^byte(mask)) - 6) & 0xf3) + 118)
	setLow8(&v32, uint32(s[386]^byte(mask))+(lookup26(uint32((s[17]&0x3f)^0x39))^mask))
	s[386] = mixIOS16ContextSeedByte(v32)
	setLow8(&v32, ((uint32(s[415])&0x88)^0xaf)-(uint32(s[415])&4|0xd8))
	v33 = uint32(table9[(s[57]&0x3f)^0x39])
	st.firstLane0Source = 115
	v34 = (((v32 & 6) ^ 0xbc) - ((v32 - 40) | 0x47) + 71) ^ 0x1a | ((v33 & 0x73) ^ 0x71)
	v35 = low8((v34 - ((2 * v34) & 0xd6) + 107) ^ 0x6b)
	t = 171 * v35
	v36 = uint32(s[101]^byte(mask)) + ((t >> 9) ^ 0xffffffc0) - ((t >> 8) & 0x7e) + 0x40
	s[101] = mixIOS16ContextSeedByte(v36)
	v37 = uint32(table9[(s[217]&0x3f)^0x39])
	v38 = ((((v37 & 0xd0) ^ 0x7f) - 2*((((v37&0xd0)^0x7f)&0x50|0xe)^((v37&0xd0)^0x7f)) + 33) ^ 0x21) & uint32(s[398]^byte(mask))
	v39 = ((2 * ((v37 & 0x2f) ^ 0x20)) & 0xcc) - ((v37 & 0x2f) ^ 0x20) + 9
	v40 = ((v38 - ((2 * v38) & 0x52) + 41) ^ 0x29) | (((v39 ^ 0x7f) + (v39 | 0xd9) + (v39 & 0x26) + 1) ^ 0x59)
	v41 = ((v40 - ((2 * v40) & 0x50) + 40) ^ 0x28) | ((uint32(s[7]) >> 1) ^ 0x3c)
	v42 = uint32(s[249]^byte(mask)) + (v41 ^ 0x2f) - ((2 * v41) & 0xa0) - 47
	s[249] = mixIOS16ContextSeedByte(v42)
	s[30] ^= 0x58
	v43 = (((((uint32(s[383]) & 0xcd) ^ 0xc8) | 0x9b) - (((uint32(s[383]) & 0xcd) ^ 0xc8) | 0x64) + 100) ^ 0x1a) | ((lookup26(uint32((s[241]&0x3f)^0x39)) & 0x32) ^ 0x30)
	v44 = (v43 - ((2 * v43) & 0x5e) + 47) ^ 0x2f
	s[215] = mixIOS16ContextSeedByte(v44 * v44 * v44)
	st.secondLane15Source = v14 ^ 0x7f
	st.seedW11 = st.secondLane15Source + 0x42
	s[446] = byte(lookup26(uint32(((byte(v14) ^ 0x7f) + 61) & 0x3f)))
	setLow8(&v14, (lookup26(uint32((s[13]&0x3f)^0x39))&0x2c)^4)
	v45 = low8((((low8((((2*v14)&0xcf)-v14+8)&0xac) ^ 0x76) + ((2 * low8((((2*v14)&0xcf)-v14+8)&0xac)) ^ 0xb7) + 46) ^ 0x2c) & 0xfe)
	v46 = uint32(s[146]^0xc7) + ((2 * uint32(s[146]^0x38)) & 0x7c) + 66
	v47 = ((2 * v46 * v46 * v46) & 0x7c) + ((v46 * v46 * v46) ^ 0xbe)
	v48 = (v45 - ((2 * low8(v45)) & 0x78) + 382003516) ^ 0x16c4e93c
	s[381] = byte(((v48 << ((v47 + 2) & 7)) - ((2 * (v48 << ((v47 + 2) & 7))) & 0x4c) + 38) ^ ((v48 >> ((6 - v47) & 7)) - ((2 * (v48 >> ((6 - v47) & 7))) & 0x44) + 34) ^ 0x7d)
	v49 = uint32(s[131]) ^ mask
	v50 = uint32(s[393]) ^ mask
	v51 = (((v50 | v49) - ((2 * (v50 | v49)) & 0x58) + 44) ^ 0x2c) & (uint32(s[400]) ^ mask)
	v52 = ((v51 - ((2 * v51) & 0xffffffd4) + 106) ^ 0x6a) | (((v50 & v49) - ((2 * (low8(v50) & low8(v49))) & 0x20) + 16) ^ 0x10)
	setLow8(&v49, lookup20(uint32((s[220]&0x3f)^0x39)))
	v53 = (v52 - ((2 * v52) & 0x54) + 42) ^ 0x2a
	setLow8(&v50, (low8(v53)>>(low8(v49)&7^1))-((2*(low8(v53)>>(low8(v49)&7^1)))&0x94))
	v54 = v53 << (((((v49 ^ 0x86) + 1) ^ 6) + ((2 * ((v49 ^ 0x86) + 1)) & 4) + 2) & 7)
	setLow8(&v30, ((v54-((2*v54)&4)+2)^(v50+74)^0x48)+uint32(s[330]^byte(mask)))
	s[330] = mixIOS16ContextSeedByte(v30)
	v55 = (uint32(s[10]) >> 1) ^ 0x3c
	setLow8(&v54, (lookup20(uint32((s[27]&0x3f)^0x39))^5)-124)
	setLow8(&v54, ((2*v54*v54)&0x3c)+((v54*v54)^0x1e))
	v56 = (v55 - ((2 * v55) & 0x16) + 470078731) ^ 0x1c04d50b
	setLow8(&v56, ((v56>>((v54+2)&7))-((2*(v56>>((v54+2)&7)))&0xd2)+105)^((v56<<((6-v54)&7))-((2*(v56<<((6-v54)&7)))&0xc2)-31))
	setLow8(&v56, ^(((2*v56)^0x10)+(v56^0x77))+uint32(s[67]^byte(mask)))
	s[67] = mixIOS16ContextSeedByte(v56)
	setLow8(&v45, uint32(table9[(s[136]&0x3f)^0x39]))
	st.secondLane8Source = (v27 ^ 0x18) + (((2 * v27) & 0xffffffe8) ^ 0xffffffc8)
	setLow8(&v56, (((((v45&0xa0)+((v45&0xac)^0xf3)+((v45&0xa0)|0x1f))|1)^0x2a)-1)|0x12)
	setLow8(&v56, uint32(s[195]^byte(mask))+2*v56+(v56^0x7f)-127)
	s[195] = mixIOS16ContextSeedByte(v56)
	v57 = (lookup26(uint32((s[182]&0x3f)^0x39)) ^ mask) + 13
	v58 = ((2 * v57) & 0xffffffbf) + (v57 ^ 0x5f)
	st.seedW9 = v58 - 1
	v59 = 171 * (uint32(table9[(s[56]&0x3f)^0x39]) ^ 0x9f)
	v60 = ((v59 >> 8) & 0xde) + ((v59 >> 9) ^ 0xffffffef)
	st.seedW10 = v60 + 0x7b
	setLow8(&v59, lookup26(uint32((s[196]&0x3f)^0x39))^mask)
	v61 = lookup20(uint32((s[21]&0x3f)^0x39)) ^ mask
	setLow8(&v59, (^((v61|v59)-((2*(v61|v59))&0x33)+89)&0x49)|(((v61&v59)-((2*(v61&v59))&0xaa)+85)^0x55))
	setLow8(&v59, (lookup20(uint32((s[127]&0x3f)^0x39))^mask)+(v59^0xc2)-((2*v59)&0x7a)+62)
	setLow8(&v59, uint32(s[423]^byte(mask))+(v59^0xed)+((2*v59)&0xda)+19)
	s[423] = mixIOS16ContextSeedByte(v59)
	setLow8(&v59, uint32(s[140])&0x2e)
	st.firstLane14Source = 42
	setLow8(&v59, ((2*(v59^0x2a))|0xc2)-(v59^0x2a)+31)
	setLow8(&v59, ((v59&0x20)|((v59&0x1e)^3))+63)
	setLow8(&v59, ((((v59&0x3e)^0xe1)+(((2*v59)&0x5c)^0xbf)+47)^0x2e)&((-(lookup20(uint32((s[65]&0x3f)^0x39))&2)-34)^0x1e))
	s[369] = byte(v59 - ((2 * v59) & 0xf0) + 121)
	setLow8(&v59, (((^uint32(s[134])&0x80)|0x5d)-((^uint32(s[134])&9)|0xa2)-94)^0x1f)
	setLow8(&v59, ((v59-2*(v59&1)+53)&0x8b)^0xf7)
	v62 = low8((v59 - 2*(v59&3) - 65) ^ 0x47)
	s[321] = byte(v62/5 - (((205 * v62) >> 9) & 0x72) + 121)
	v63 = 171 * (uint32(s[339]) ^ mask)
	setLow8(&v63, (((v63>>9)-(((v63>>8)&0xff)&0x9e)+79)&0xcd)^0xcc)
	setLow8(&v63, (v63-((2*v63)&0x12)+25)^0x29)
	setLow8(&v63, ((((2*v63)&0x16)-v63-12)^0x45)|((59-(((lookup26(uint32((s[39]&0x3f)^0x39))^0xf9)+50)&0x32))^0x3b))
	setLow8(&v63, uint32(s[330]^byte(mask))+(v63^0x3d)+((2*v63)&0x7a)-61)
	s[330] = mixIOS16ContextSeedByte(v63)
	v64 = (uint32(s[322]) & 7) ^ 1
	v65 = ((0x37 >> ((-v64) & 7)) + ((2 * low8(uint32(int32(-56)>>((-v64)&7)))) | 0xffffffc3) + 1611218143) ^ ((55 << v64) - ((2 * (55 << v64)) & 0x9f8) + 1883071740)
	v66 = ((((v65 & 0x3d2) ^ 0x2f) + (((2 * v65) & 0x120) ^ 0x3fd) + 146) ^ 0x91) & ((uint32(s[401]^byte(mask)) - ((2 * uint32(s[401]^byte(mask))) & 0x36) + 2089402907) ^ 0x7c89c21b)
	v67 = (((^v65) & 0x2d) - ((2 * ((^low8(v65)) & 0x2d)) & 0xf9) + 509881004) ^ 0xa614ca3
	v68 = ((v66 - ((2 * v66) & 0x18ba) + 167914589) ^ 0xa022c5d) | (((v67 | 0x796adec) - (v67 | 0xf8695213) - 127315437) ^ 0x1393cbee)
	v69 = ((v31 + 57) ^ 0x72) + ((v68 - ((2 * v68) & 0xac) - 42) ^ 0x3d) + (((2 * (v68 - ((2 * v68) & 0xac) - 42)) & 0xffffffd6) ^ 0xffffff84) + 21
	st.firstLane9Source = (v69 ^ 0xfffffffe) + ((2 * v69) & 0xfffffffc)
	st.seedW15 = st.firstLane9Source + 0x74
	s[151] = byte(mask)
	setLow8(&v69, uint32(s[237]^byte(mask))+uint32(table9[(s[201]&0x3f)^0x39]^0x86))
	s[237] = mixIOS16ContextSeedByte(v69)
	v70 = uint32(s[400]) ^ mask
	v71 = lookup20(uint32((s[120]&0x3f)^0x39)) ^ mask
	v72 = (((v71 | v70) - ((2 * (v71 | v70)) & 0xffffffb8) + 92) ^ 0x5c) & (uint32(s[392]) ^ mask)
	v73 = ((v72 - ((2 * v72) & 0xffffffc8) + 100) ^ 0x64) | (((v71 & v70) - ((2 * (v71 & v70)) & 0xffffff8c) + 70) ^ 0x46)
	v74 = uint32(s[436]) ^ mask
	v75 = (v73 - ((2 * v73) & 0xffffffba) + 93) ^ 0x5d
	v76 = (((v75 | v74) - ((2 * (v75 | v74)) & 0xffffffe7) + 115) & 0x4f) ^ 0x72
	v77 = (v75 & v74) - ((2 * (v75 & v74)) & 0xffffffd2)
	t = ((((2 * v76) | 4) - v76 - 2) ^ 0x33) | ((v77 + 105) ^ 0x69)
	v78 = ((2 * t) & 0xffffffb6) + (t ^ 0x5b)
	st.secondLane14Source = ((118 - 2*v78) & 0xfffffff3) + v78
	setLow8(&v76, uint32(s[327]))
	setLow8(&v78, ((lookup26(uint32((byte(v58)+33)&0x3f))>>1)^0x3c)&(v76^mask))
	v66 = low8(v78 - ((2 * v78) & 0xac))
	t = uint32(s[208]^byte(mask)) + 43
	v17 = t ^ 0xfffffffc
	t = v17 + ((t << 1) & 0xfffffff8) + 4
	t &= v76 ^ 0xffffff86
	v15 = (t << 1) & 0xffffff9a
	t = (t - v15 + 0x4d) ^ 0x4d
	v66 = ((v66 + 0x56) ^ 0x56) | t
	v66 += uint32(s[335] ^ byte(mask))
	setLow8(&v78, lookup20(uint32((s[162]&0x3f)^0x39)))
	s[335] = mixIOS16ContextSeedByte(v66)
	setLow8(&v66, ((((v78&0x81)^0x7f)+2*(v78&0x81)-99)^0x63)&uint32(s[323]^byte(mask)))
	setLow8(&v66, ((v66-((2*v66)&0x62)+49)^0x31)|((v78&0x7e)^0x78))
	s[394] ^= byte((low8((v66-((2*v66)&0x87)+67)&0xfe) >> 1) ^ 0x21)
	setLow8(&v66, lookup26(uint32((s[65]&0x3f)^0x39))^mask)
	s[356] ^= byte(v66-((2*v66+98)&0xef)-88) ^ 0x78
	setLow8(&v66, uint32(s[103]^0x86)+uint32(s[436]^byte(mask))+1)
	s[436] = mixIOS16ContextSeedByte(v66)
	setLow8(&v66, (2*lookup20(uint32((s[173]&0x3f)^0x39))^0xc)+2)
	setLow8(&v66, uint32(s[227]^byte(mask))+(v66^0xed)+((2*v66)&0xd8)+19)
	s[227] = mixIOS16ContextSeedByte(v66)
	s[383] ^= byte(lookup20(uint32((byte(v60)+17)&0x3f))) ^ byte(mask)
	setLow8(&v66, uint32(s[26]^byte(mask))*uint32(s[26]^byte(mask)))
	setLow8(&v66, uint32(s[350]^byte(mask))+(v66^0xa1)-((2*v66)&0xbc)+95)
	s[350] = mixIOS16ContextSeedByte(v66)
	setLow8(&v72, uint32(s[385]^byte(mask)))
	setLow8(&v66, lookup26(uint32((s[136]&0x3f)^0x39))^mask)
	v79 = (((v66 | v72) - ((2 * (v66 | v72)) & 0x87) + 67) ^ 0x43) & uint32(s[378]^byte(mask))
	setLow8(&v66, ((v66&v72)-((2*(v66&v72))&0x16)+11)^0x0b)
	setLow8(&v66, ((((v79 - ((2 * v79) & 0x36) + 27) ^ 0x1b) | v66) - ((2 * (((v79 - ((2 * v79) & 0x36) + 27) ^ 0x1b) | v66)) & 0x10) + 8))
	v80 = uint32(s[374]) >> 1
	setLow8(&v32, (v80&0x24)+((v80&0x3d)^0xf7)+((v80&0x24)|0x19)+1)
	setLow8(&v32, ((((2*((v66&0xbd)^0x28))|0x42)-((v66&0xbd)^0x28)-33)^1)|((((v32&0xfe)^0x16)+(v32^0xe9)-((v32^0xe9)&0xfe))^0x3a))
	setLow8(&v66, ((v32-((2*v32)&0xae)+87)^0x57)|((((v66^8)&(v80^0x3c))-((2*((v66^8)&(v80^0x3c)))&0xb4)+90)^0x5a))
	s[358] = mixIOS16ContextSeedByte(v66)
	v81 = (uint32(s[422]^byte(mask)) - ((2 * uint32(s[422]^byte(mask))) & 0x90) + 989510472)
	v82 = (v81 & 0x8a) ^ 8
	v83 = ((uint32(s[92]^byte(mask)) - ((2 * uint32(s[92]^byte(mask))) & 0xc8) + 96724580) ^ 0xc2a664) & (v81 ^ 0x4b7)
	v84 = ((v83 - ((2 * v83) & 0xe74177e4) + 1939913714) ^ 0x73a0bbf2) | ((v82 + 1896887057) ^ 0x71103311)
	v85 = (v84 - ((2 * v84) & 0x4c3b7344) + 639482274) ^ 0x261db9a2
	setLow8(&v82, (3-((205*uint32(s[155]^byte(mask)))>>10))&7^3)
	setLow8(&v85, ((v85<<v82)-((2*(v85<<v82))&0x52)+41)^((v85>>negatedByteShift(v82))-((2*(v85>>negatedByteShift(v82)))&0xb2)-39))
	setLow8(&v85, uint32(s[395]^byte(mask))+(v85^0x26)+(((2*v85)&0x52)^0xbf)+43)
	s[395] = mixIOS16ContextSeedByte(v85)
	s[345] ^= 0xfd
	setLow8(&v85, uint32(s[366]^byte(mask))*uint32(s[366]^byte(mask)))
	setLow8(&v85, uint32(0xffffffd3)*((v85-((2*v85)&0x64)+50)^0x32))
	setLow8(&v85, uint32(s[343]^byte(mask))+(v85^0xbe)+((2*v85)&0x7c)+66)
	s[343] = mixIOS16ContextSeedByte(v85)
	v86 = ((((uint32(s[69]) & 0xea) ^ 0x6c) + ((2 * ((((uint32(s[69]) & 0xea) ^ 0x6c) | 0x33) ^ (uint32(s[69]) & 0xea))) ^ 0x41) + 51) ^ 0x32) * (lookup26(uint32((s[116]&0x3f)^0x39)) ^ 0xffffff86)
	st.seedW28 = (v86 ^ 0xffffffdf) + ((2 * v86) & 0xffffffbf) - 0x49
	setLow8(&v86, (2*lookup20(uint32((s[85]&0x3f)^0x39)))^0xf2)
	s[96] = byte((v86 - ((2 * v86) & 0x58) + 45) ^ 0xab)
	v87 = uint32(s[39])
	st.secondLane11Source = 55
	v88 = (((v87 >> 1) & 0x69) ^ 0x37) + ((v87 & 0x12) ^ 0x10)
	st.seedW12 = v88 - 0x71
	v89 = low8(v88+71) - ((2 * low8(v88+71)) & 0x64) + 301804594
	setLow8(&v80, (lookup26((v89&0x2f)^0x22)^mask)&(uint32(table9[(s[33]&0x3f)^0x39])^mask))
	s[373] ^= byte((v80 - ((2 * v80) & 0x0a) + 5) ^ 5)
	v90 = uint32((s[239] & 0x3f) ^ 0x39)
	v91 = (lookup20(v90) ^ mask) | (uint32(s[148]) ^ mask)
	v92 = v91 - ((2 * v91) & 0xffffffc0) + 96
	v93 = (((2 * ((v92 & 0xffffffc6) ^ 0x43)) & 0xfffffffb) - ((v92 & 0xffffffc6) ^ 0x43) - 70) ^ 0xffffffba
	v94 = ((2 * v93) & 0x56) - v93 + 84
	v95 = (v94 ^ 0x57) | ((^lookup20(uint32((s[105] & 0x3f) ^ 0x39))) & 0x10)
	v96 = uint32(s[354])
	v97 = uint32(s[221]^byte(mask)) & uint32(byte(v96)^byte(mask))
	setLow8(&v13, uint32(s[339]^byte(mask))&uint32(byte(v96)^0x86))
	setLow8(&v13, ((v13-((2*v13)&0xc7)+99)^0x63)|((v97-((2*v97)&0x34)+26)^0x1a))
	setLow8(&v13, ((v13-2*(v13&0x1f)+95)&0x7f)^0xdf)
	st.firstLane13Source = uint32(table9[v90])
	s[441] = mixIOS16ContextSeedByte(v13)
	v98 = (205 * (lookup26(uint32((s[171]&0x3f)^0x39)) ^ mask)) >> 10
	setLow8(&v98, uint32(s[24]^byte(mask))+2*v98+(v98^0x7f)-127)
	s[44] ^= byte((v98 - ((2 * v98) & 0x24) + 18) ^ 0x12)
	setLow8(&v98, (((((uint32(s[137])>>1)&0x30)^0xaf)-1)&0x10|((uint32(s[137])>>1)&0x40)^0x41)+(((((uint32(s[329])&3)^0x3e)+(((((uint32(s[137])>>1)&0x30)^0xaf)-1)&0x28))|0x18)^0x57)+127)
	v99 = ((v98 ^ 0xd8) - ((2 * v98) & 0x4a) + 37) & 0xfb
	s[423] ^= byte(((v99 ^ 0x25) - ((2 * (v99 ^ 0x25)) & 0xe7) + 111) ^ 0x77)
	t = (((2 * ((uint32(s[67]) & 0xef) ^ 0x40)) | 0x2e) - ((uint32(s[67]) & 0xef) ^ 0x40) - 23) ^ 0x3e
	s[344] ^= byte(3*t-((6*t)&0x36)+27) ^ 0x1b
	s[370] = 0xcc
	s[419] ^= 0xbd
	v100 = lookup26(uint32((s[37] & 0x3f) ^ 0x39))
	v101 = ((v100 & 0x5c) ^ 0x59) - ((^v100) | 0xfd) - 2
	v102 = (v101 & 0x9c) - (v101 | 0x9d)
	setLow8(&v76, (v102^0x63)|((uint32(s[400])&0xa1)^0x21))
	setLow8(&v76, ((v76-2*((v76&0x74)^(v102&0x10))+100)^0x6a)+uint32(s[188]^byte(mask)))
	setLow8(&v76, v76-((2*v76)&0xf3)+121)
	s[188] = byte(v76)
	v103 = uint32(s[61]) ^ mask
	v104 = uint32(table9[(s[193]&0x3f)^0x39]) ^ mask
	v105 = (((v104 | v103) - ((2 * (v104 | v103)) & 0xb8) + 92) ^ 0x5c) & (uint32(s[403]) ^ mask)
	v106 = ((v105 - 2*(v105&3) + 3) ^ 3) | (((v104 & v103) - ((2 * (v104 & v103)) & 0x5e) + 47) ^ 0x2f)
	v107 = uint32(s[357]^byte(mask)) + (v106 ^ 0x52) - ((2 * v106) & 0x5a) - 82
	s[357] = mixIOS16ContextSeedByte(v107)
	v108 = (lookup26(uint32((s[159]&0x3f)^0x39)) ^ mask) & (v94 ^ 0xa8)
	st.firstLane12Source = 52 - st.secondLane14Source
	setLow8(&v77, ((v108-((2*v108)&0x34)+26)&0x6e)^0x0a)
	st.secondLane14Source = 40
	t = ((v77 - ((2 * v77) & 0x87) + 66) ^ 0x42) | ((v92 & 0x42) ^ 0x40)
	s[371] ^= byte(t-2*(t^((v77-((2*v77)&0x87)+66)&0x28))+87) ^ 0x57
	setLow8(&v77, uint32(s[321]^byte(mask)))
	v109 = v77 + 45 - ((2 * v77) & 0xbc)
	v110 = uint32(s[116]) ^ mask
	setLow8(&v92, uint32(s[416]^byte(mask)))
	v111 = (((v92 | v110) - 2*((v92|v110)&1) + 1) ^ 1) & (uint32(s[349]) ^ mask)
	v112 = ((v111 - ((2 * v111) & 0x5e) + 47) ^ 0x2f) | (((v92 & v110) - ((2 * (v92 & v110)) & 0xf0) + 120) ^ 0x78)
	v113 = (v112 - ((2 * v112) & 0xd4) + 106) ^ 0x6a
	setLow8(&v77, ((v113&v77)-((2*(v113&v77))&0x44)+34)^0x22)
	v89 >>= 1
	setLow8(&v77, ((v77-((2*v77)&0xa2)-47)^0xd1)|(((((v109-79)^0xde)&(v89^0x19))-((2*(((v109-79)^0xde)&(v89^0x19)))&0xf2)+121)^0x79))
	v114 = ((v113 - ((2 * v113) & 0x80) + 64) ^ 0x40) & (v89 ^ 0x19)
	setLow8(&v77, ((v77-((2*v77)&0x84)-62)^0xc2)|((v114-((2*v114)&0x4e)+39)^0x27))
	v115 = lookup20(uint32((byte(v76) & 0x3f) ^ 0x39))
	v116 = uint64(v115^1)<<32 | uint64(v115^0x78)<<24
	s[347] = byte((v77 - ((2 * v77) & 0xa2) - 47) ^ 0xa8)
	st.secondLane2Source = uint32((uint64(v116) >> 26) ^ 0xffffffb2)
	setLow8(&v115, ((uint32(s[4])&3)^0xbd)+(uint32(s[4])|0xfb))
	v117 = (uint32(s[430]^byte(mask)) - ((2 * uint32(s[430]^byte(mask))) & 0x19a) + 746232269) ^ 0x2c7a99cd
	setLow8(&v115, (((uint32(0xfffffffe)-v115)^3)+((v115+1)&0x38)-((uint32(0xfffffffe)-v115)&0x38))^0x7c)
	setLow8(&v117, ((v117>>negatedByteShift(v115))-((2*(v117>>negatedByteShift(v115)))&0xdc)-18)^((v117<<(v115&31))-((2*(v117<<(v115&31)))&0x52)+41))
	setLow8(&v115, uint32(s[381]^byte(mask)))
	setLow8(&v89, (v117^0xc7)&((v115-((2*v115)&0xa0)-48)^0xd0))
	v118 = uint32(s[247]) ^ mask
	setLow8(&v76, lookup20(uint32((s[41]&0x3f)^0x39))^mask)
	setLow8(&v92, (((v76|v118)-((2*(v76|v118))&0x83)+65)^0x41)&uint32(s[415]^byte(mask)))
	setLow8(&v76, ((v92-((2*v92)&0xda)+109)^0x6d)|(((v76&v118)-((2*(v76&v118))&0xfc)+126)^0x7e))
	setLow8(&v82, (v76-((2*v76)&0x44)+34)^0x22)
	setLow8(&v115, ((((127-(v82&v115))^0x7f)-((2*((127-(v82&v115))^0x7f))&0x7f)-65)^0xbf)|((v89-((2*v89)&0xb4)-38)^0xda))
	setLow8(&v117, ((v82-((2*v82)&0xd2)-23)^0xe9)&(v117^0xc7))
	setLow8(&v117, ((v115-((2*v115)&0x40)+32)^0x20)|((v117-((2*v117)&0x7e)-65)^0xbf))
	t = v117 - ((2 * v117) & 0x62) - 79
	setLow8(&v117, uint32(s[354]^byte(mask))+(t^0xde)+(((2*t)&0xdf)^0x42)-111)
	s[354] = mixIOS16ContextSeedByte(v117)
	setLow8(&v117, uint32(s[442]^byte(mask))-((2*uint32(s[442]^byte(mask)))&0xbf)-33)
	setLow8(&v115, ((v117&0x23)^0xfc)+((2*(v117&0x23))^6)+1)
	setLow8(&v117, ((uint32(s[372]^byte(mask))-((2*uint32(s[372]^byte(mask)))&0x1a)+13)^0x0d)&(v117^0x20))
	setLow8(&v117, ((v117-((2*v117)&0x90)-56)^0xc8)|v115)
	setLow8(&v117, (v117-((2*v117)&0xa0)-48)^0xd0)
	s[339] = byte((v117*v117 - ((2 * v117 * v117) & 0x80) + 64) ^ 0x39)
	setLow8(&v117, ((2*((uint32(s[444])&0x25)^0x21))|3)-((uint32(s[444])&0x25)^0x21))
	setLow8(&v117, (v117^0xfe)+(v117|0x19)+(v117&0xe6)+1)
	v119 = uint32(s[322]^byte(mask)) + ((v117 & 0xf5) ^ 0x99)
	st.secondLane7Source = st.secondLane8Source + 28
	st.secondLane15Source = (v95 ^ 0x7a) + ((2 * v95) & 0xfffffff4) - 48
	setLow8(&v117, v119+(((2*v117)&0xea)^0xcd)+127)
	setLow8(&v117, uint32(s[361]^byte(mask))+(v117^0x5d)+((2*v117)&0xba)-93)
	s[361] = mixIOS16ContextSeedByte(v117)
	st.firstLane5Source = 17
	st.firstLane9Source = 185
	st.secondLane8Source = 197
	st.seedW17 = 0x15
	_ = v15
	return ios16ContextSparseResult{stream: s, state: st}
}
