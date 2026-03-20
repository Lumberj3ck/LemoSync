export interface Client {
	name: string;
	key: string;
	online?: boolean;
}

export interface StoredMessage {
	nonce: string;
	data: string;
	from: string;
}

export interface Message {
	action: string;
	data: any;
}

export interface Response {
	response: string;
	data: any;
}
