"""Opt-in reverse HTTP/2 streams over an authenticated WSS connection.

The gateway opens HTTP/2 requests. The appliance accepts exactly one fixed
destination, its loopback device API. The existing end-to-end TLS session
remains inside DATA frames. No user-provided authority is dialled.
"""
import asyncio
from contextlib import suppress

import h2.config
import h2.connection
import h2.events
import h2.exceptions
import h2.settings

WIDTH = 48
HEADERS = [(":method","POST"),(":scheme","https"),(":authority","device.invalid"),(":path","/device")]


class Stream:
    def __init__(self, link, number):
        self.link, self.number = link, number
        self.queue = asyncio.Queue(maxsize=64)
        self.task = None
        self.ack = not link.client
        self.closed = False

    async def send_bytes(self, data):
        while data:
            async with self.link.condition:
                await asyncio.wait_for(self.link.condition.wait_for(
                    lambda: self.closed or self.link.room(self.number)>0), 30)
                if self.closed:
                    raise ConnectionError("stream closed")
                n=min(len(data),self.link.room(self.number))
                self.link.h2.send_data(self.number,data[:n])
                data=data[n:]
                await self.link.flush()

    # connector.pipe_socket uses the websockets client interface.
    send = send_bytes

    def __aiter__(self):
        return self

    async def __anext__(self):
        if self.closed:
            raise StopAsyncIteration
        item=await self.queue.get()
        if item is None:
            raise StopAsyncIteration
        data,size=item
        async with self.link.condition:
            self.link.h2.acknowledge_received_data(size,self.number)
            await self.link.flush()
        return data

    async def close(self):
        await self.link.drop(self.number)


class Link:
    def __init__(self,send,client,serve=None):
        self.send,self.client,self.serve=send,client,serve
        self.h2=h2.connection.H2Connection(config=h2.config.H2Configuration(
            client_side=client,header_encoding="utf-8"))
        self.streams={}
        self.condition=asyncio.Condition()
        self.closed=False
        self.tasks=set()

    async def start(self):
        self.h2.initiate_connection()
        self.h2.update_settings({h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS:WIDTH})
        self.h2.increment_flow_control_window(1024*1024)
        await self.flush()

    def room(self,number):
        return min(self.h2.local_flow_control_window(number),self.h2.max_outbound_frame_size)

    async def flush(self):
        raw=self.h2.data_to_send()
        if raw:
            await asyncio.wait_for(self.send(raw),15)

    async def open(self):
        async with self.condition:
            if not self.client or self.closed or len(self.streams)>=WIDTH:
                raise ConnectionError("unavailable controller link")
            number=self.h2.get_next_available_stream_id()
            self.h2.send_headers(number,HEADERS)
            stream=self.streams[number]=Stream(self,number)
            await self.flush()
            return stream

    async def run_service(self,stream):
        try:
            await self.serve(stream)
        except (OSError,h2.exceptions.H2Error,asyncio.TimeoutError):
            pass
        finally:
            await stream.close()

    def discard(self,number,reset):
        stream=self.streams.pop(number,None)
        if stream:
            stream.closed=True
            while not stream.queue.empty():
                item=stream.queue.get_nowait()
                if item is not None:
                    self.h2.acknowledge_received_data(item[1],number)
            stream.queue.put_nowait(None)
        if reset:
            with suppress(h2.exceptions.StreamClosedError):
                self.h2.reset_stream(number)

    async def drop(self,number):
        async with self.condition:
            if number in self.streams:
                self.discard(number,not self.closed)
                self.condition.notify_all()
                await self.flush()

    async def receive(self,data):
        async with self.condition:
            for e in self.h2.receive_data(data):
                k=getattr(e,"stream_id",None)
                s=self.streams.get(k)
                if isinstance(e,h2.events.RequestReceived):
                    if self.client or e.headers!=HEADERS or len(self.streams)>=WIDTH:
                        self.discard(k,True)
                        continue
                    s=self.streams[k]=Stream(self,k)
                    self.h2.send_headers(k,[(":status","200")])
                    s.task=asyncio.create_task(self.run_service(s))
                    self.tasks.add(s.task)
                    s.task.add_done_callback(self.tasks.discard)
                elif isinstance(e,h2.events.ResponseReceived):
                    if not s or e.headers!=[(":status","200")]:
                        self.discard(k,True)
                    else:
                        s.ack=True
                elif isinstance(e,h2.events.DataReceived):
                    if not s or not s.ack or s.queue.full():
                        self.h2.acknowledge_received_data(e.flow_controlled_length,k)
                        self.discard(k,True)
                    else:
                        s.queue.put_nowait((e.data,e.flow_controlled_length))
                elif isinstance(e,(h2.events.StreamReset,h2.events.StreamEnded)):
                    self.discard(k,isinstance(e,h2.events.StreamEnded))
                elif isinstance(e,h2.events.ConnectionTerminated):
                    raise ConnectionError("controller link ended")
            self.condition.notify_all()
            await self.flush()

    async def stop(self):
        async with self.condition:
            self.closed=True
            for k in list(self.streams):
                self.discard(k,False)
            self.condition.notify_all()
        tasks=list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)
