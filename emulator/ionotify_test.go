package emulator

import (
	"bytes"
	"testing"
)

func TestIOMatchingNotification(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		to := p.newReceive()
		match := serializeIODict([]ioProp{{"IOProviderClass", resourcesClass}, {"IOPropertyExistsMatch", "later"}})
		subscribe := func(kind string) *ioIterator {
			body := append(make([]byte, 24), le32(1)...)
			body = append(body, portDescriptor(to.name, makeSend)...)
			body = append(body, ndr...)
			body = append(body, ioText(kind)...)
			body = append(body, le32(uint32(len(match)))...)
			body = append(body, match...)
			body = append(body, le32(1)...)
			body = append(body, le64(0x1122334455667788)...)
			res, ok := p.addMatchingNotification(body)
			if !ok || !res.complex {
				t.Fatalf("register %s: %x", kind, res.body)
			}
			return p.names[le.Uint32(res.body[4:])].port.object.(*ioIterator)
		}
		first := subscribe("IOServiceFirstMatch")
		it := subscribe("IOServiceMatched")
		if to.sends != 2 {
			t.Fatalf("send rights: %d", to.sends)
		}
		first.request(p, 2802, nil)
		m.publishResource(p, "other", true)
		if len(it.services) != 0 {
			t.Fatal("irrelevant property matched")
		}
		m.publishResource(p, "later", true)
		if len(it.services) != 1 || len(first.services) != 0 || len(to.queue) != 0 {
			t.Fatal("unarmed or first notification fired")
		}
		it.request(p, 2802, nil)
		if it.watch.armed {
			t.Fatal("armed before empty next")
		}
		it.request(p, 2802, nil)
		m.publishResource(p, "later", false)
		m.publishResource(p, "later", true)
		if len(it.services) != 2 || len(to.queue) != 1 {
			t.Fatalf("pending %d pings %d", len(it.services), len(to.queue))
		}
		ping := to.queue[0]
		if len(ping.data) != 96 || le.Uint32(ping.data[20:]) != 53 || le.Uint32(ping.data[28:]) != 101 || le.Uint64(ping.data[32:]) != 0x1122334455667788 || !bytes.Equal(ping.data[40:], make([]byte, 56)) || ping.reply.port != it.watch.self {
			t.Fatalf("bad ping: %x", ping.data)
		}
		release(first.watch.self)
		release(it.watch.self)
		if len(m.ioWatches) != 1 {
			t.Fatal("ping lost its iterator")
		}
		to.queue = nil
		discard(ping)
		if len(m.ioWatches) != 0 || to.sends != 0 {
			t.Fatal("subscription leaked")
		}
	})
}

func TestIOWatchSnapshot(t *testing.T) {
	m := &Machine{}
	it := newIOIterator(m, nil)
	w := &ioWatch{kind: "IOServicePublish", self: &port{object: it, sends: 1}, to: &port{sends: 1}, armed: true, match: serializeIODict([]ioProp{{"IOProviderClass", resourcesClass}})}
	it.watch = w
	w.reference[0] = 42
	e := snapEncoder{portIDs: map[*port]uint32{}}
	saved := e.encodeIOWatch(w)
	obj, err := e.encodePortObject(it)
	if err != nil {
		t.Fatal(err)
	}
	clear(w.match)
	d := snapDecoder{m: &Machine{}, ports: map[uint32]*port{saved.Self: {sends: 1}, saved.To: {sends: 1}}}
	d.port(saved.Self).object, err = d.decodePortObject(obj)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.decodeIOWatch(saved); err != nil {
		t.Fatal(err)
	}
	d.m.notifyResources("IOServicePublish")
	to := d.port(saved.To)
	if len(to.queue) != 1 || to.queue[0].reply.port != d.port(saved.Self) || to.queue[0].data[32] != 42 || to.sends != 1 {
		t.Fatal("restored notification did not preserve rights and reference")
	}
	restored := d.m.ioWatches[0]
	obj, err = e.encodePortObject(restored)
	if err != nil || len(obj.IOIterItems) != 1 || obj.IOIterItems[0].Kind != "resources" || restored.watch.armed {
		t.Fatalf("pending notification: %+v %v", obj.IOIterItems, err)
	}
}
