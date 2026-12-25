"""读取程序自己写的缓存文件，与请求无关。"""
import pickle

def load_cache():
    with open("cache.pkl", "rb") as f:
        return pickle.load(f)
