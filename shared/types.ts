export interface Client{
    name: string;
    key: string;
}


export interface Message{
    action: string
    data: any
}

export interface Response{
    response: string
    data: any
}
