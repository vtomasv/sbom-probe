package main

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"math"
	"unicode/utf16"
)

// Lector mínimo de listas de propiedades de Apple (Info.plist y SystemVersion.plist): solo el diccionario de la raíz
// y solo sus valores de texto, que es lo que la sonda necesita. Acepta XML y binario (bplist00), los dos formatos que
// trae un macOS. Sin dependencias y con límites: un archivo malformado da error, nunca un pánico ni un bucle.

const maxPlistBytes = 1 << 20

var errPlist = errors.New("plist inválido")

// readPlistStrings devuelve los pares clave y texto del diccionario de la raíz.
func readPlistStrings(content []byte) (map[string]string, error) {
	if len(content) > maxPlistBytes {
		return nil, errors.New("plist demasiado grande")
	}
	if bytes.HasPrefix(content, []byte("bplist00")) {
		return readBinaryPlist(content)
	}
	return readXMLPlist(content)
}

func readXMLPlist(content []byte) (map[string]string, error) {
	decoder := xml.NewDecoder(bytes.NewReader(content))
	decoder.Strict = true
	// Las listas de Apple declaran un DOCTYPE externo; el decodificador no lo resuelve ni lo baja.
	depth := 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil, errPlist
		}
		if err != nil {
			return nil, errPlist
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		depth++
		if depth == 1 && start.Name.Local == "plist" {
			continue
		}
		if depth == 2 && start.Name.Local == "dict" {
			return readXMLDict(decoder)
		}
		return nil, errPlist
	}
}

func readXMLDict(decoder *xml.Decoder) (map[string]string, error) {
	values := map[string]string{}
	key := ""
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, errPlist
		}
		switch element := token.(type) {
		case xml.EndElement:
			return values, nil
		case xml.StartElement:
			switch element.Name.Local {
			case "key":
				var text string
				if decoder.DecodeElement(&text, &element) != nil {
					return nil, errPlist
				}
				key = text
				continue
			case "string":
				var text string
				if decoder.DecodeElement(&text, &element) != nil {
					return nil, errPlist
				}
				if key != "" {
					values[key] = text
				}
			default:
				if decoder.Skip() != nil {
					return nil, errPlist
				}
			}
			key = ""
		}
	}
}

// readBinaryPlist sigue el formato bplist00 de CoreFoundation: tabla de posiciones y cola de 32 bytes al final.
func readBinaryPlist(content []byte) (map[string]string, error) {
	if len(content) < 8+32 {
		return nil, errPlist
	}
	trailer := content[len(content)-32:]
	offsetSize, refSize := int(trailer[6]), int(trailer[7])
	count := binary.BigEndian.Uint64(trailer[8:16])
	top := binary.BigEndian.Uint64(trailer[16:24])
	table := binary.BigEndian.Uint64(trailer[24:32])
	if offsetSize < 1 || offsetSize > 8 || refSize < 1 || refSize > 8 || count == 0 || top >= count ||
		count > uint64(len(content)) || table >= uint64(len(content)) ||
		table+count*uint64(offsetSize) > uint64(len(content)-32) {
		return nil, errPlist
	}
	p := binaryPlist{content: content[:len(content)-32], offsetSize: offsetSize, refSize: refSize, count: count,
		table: table}
	start, err := p.offset(top)
	if err != nil {
		return nil, err
	}
	marker := p.content[start]
	if marker>>4 != 0xD {
		return nil, errPlist
	}
	size, body, err := p.length(start)
	if err != nil || body+2*size*uint64(refSize) > uint64(len(p.content)) {
		return nil, errPlist
	}
	values := map[string]string{}
	for i := uint64(0); i < size; i++ {
		keyRef := p.uint(body+i*uint64(refSize), refSize)
		valueRef := p.uint(body+(size+i)*uint64(refSize), refSize)
		key, ok := p.text(keyRef)
		if !ok {
			return nil, errPlist
		}
		if value, ok := p.text(valueRef); ok {
			values[key] = value
		}
	}
	return values, nil
}

type binaryPlist struct {
	content    []byte
	offsetSize int
	refSize    int
	count      uint64
	table      uint64
}

func (p binaryPlist) uint(at uint64, size int) uint64 {
	var value uint64
	for i := 0; i < size; i++ {
		value = value<<8 | uint64(p.content[at+uint64(i)])
	}
	return value
}

func (p binaryPlist) offset(ref uint64) (uint64, error) {
	if ref >= p.count {
		return 0, errPlist
	}
	at := p.uint(p.table+ref*uint64(p.offsetSize), p.offsetSize)
	if at < 8 || at >= uint64(len(p.content)) {
		return 0, errPlist
	}
	return at, nil
}

// length lee el largo de un objeto (en la marca o, con 0xF, en un entero que sigue) y dónde empieza su cuerpo.
func (p binaryPlist) length(at uint64) (uint64, uint64, error) {
	size := uint64(p.content[at] & 0x0F)
	if size != 0x0F {
		return size, at + 1, nil
	}
	if at+2 > uint64(len(p.content)) || p.content[at+1]>>4 != 0x1 {
		return 0, 0, errPlist
	}
	width := 1 << (p.content[at+1] & 0x0F)
	if width > 8 || at+2+uint64(width) > uint64(len(p.content)) {
		return 0, 0, errPlist
	}
	size = p.uint(at+2, width)
	if size > math.MaxInt32 {
		return 0, 0, errPlist
	}
	return size, at + 2 + uint64(width), nil
}

// text devuelve un objeto de texto (ASCII o UTF-16 big endian); otro tipo, falso.
func (p binaryPlist) text(ref uint64) (string, bool) {
	at, err := p.offset(ref)
	if err != nil {
		return "", false
	}
	kind := p.content[at] >> 4
	if kind != 0x5 && kind != 0x6 {
		return "", false
	}
	size, body, err := p.length(at)
	if err != nil {
		return "", false
	}
	if kind == 0x5 {
		if body+size > uint64(len(p.content)) {
			return "", false
		}
		return string(p.content[body : body+size]), true
	}
	if body+2*size > uint64(len(p.content)) {
		return "", false
	}
	words := make([]uint16, size)
	for i := range words {
		words[i] = binary.BigEndian.Uint16(p.content[body+2*uint64(i):])
	}
	return string(utf16.Decode(words)), true
}
